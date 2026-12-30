// Package upstream is the hub's own MCP client. The aggregated endpoint uses it
// to list and call tools on behalf of one user, keeping one session per user
// and server.
package upstream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// MaxResponseBytes bounds one response or one event of a stream.
	MaxResponseBytes = 16 << 20

	sessionIdleTTL = 30 * time.Minute
	sessionLimit   = 1024
)

// ErrRefused means the server answered 401 or 403 to the credential of the user.
var ErrRefused = errors.New("upstream refused the credential")

// RefusedError carries the status of a refusal. It matches ErrRefused.
type RefusedError struct{ Status int }

func (e *RefusedError) Error() string { return fmt.Sprintf("%s: status %d", ErrRefused, e.Status) }

func (e *RefusedError) Is(target error) bool { return target == ErrRefused }

// Unauthorized reports whether err is a 401, the answer that makes the hub
// drop the cached token of an intermediary.
func Unauthorized(err error) bool {
	var r *RefusedError
	return errors.As(err, &r) && r.Status == http.StatusUnauthorized
}

// RPCError is a JSON-RPC error answered by the server.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message) }

// Key identifies one session: a user on a server.
type Key struct{ User, Server string }

// Values of X-MCP-Credential-Type.
const (
	CredentialTypeSecret = "user-secret"
	CredentialTypeOAuth  = "user-oauth"
)

// Target is where to send a request and with which credential headers.
type Target struct {
	URL           string
	Authorization string
	// Credential and CredentialType go to X-MCP-Credential and
	// X-MCP-Credential-Type, which are used only behind an intermediary.
	Credential     string
	CredentialType string
}

// NewTarget lays out the credential headers of a server. Without an
// intermediary the user's credential is the bearer token. With one, the
// intermediary token is the bearer token and the user's credential travels in
// X-MCP-Credential, with its type. Either token may be empty when there is
// none.
func NewTarget(url, intermediaryToken, userToken, userType string) Target {
	t := Target{URL: url}
	switch {
	case intermediaryToken == "" && userToken != "":
		t.Authorization = "Bearer " + userToken
	case intermediaryToken != "":
		t.Authorization = "Bearer " + intermediaryToken
		if userToken != "" {
			t.Credential, t.CredentialType = userToken, userType
		}
	}
	return t
}

// BearerToken is the token in Authorization, empty when there is none.
func (t Target) BearerToken() string {
	tok, _ := strings.CutPrefix(t.Authorization, "Bearer ")
	return tok
}

// SetHeaders sets the credential headers and removes any the header map had.
func (t Target) SetHeaders(h http.Header) {
	h.Del("Authorization")
	h.Del("X-Mcp-Credential")
	h.Del("X-Mcp-Credential-Type")
	if t.Authorization != "" {
		h.Set("Authorization", t.Authorization)
	}
	if t.Credential != "" {
		h.Set("X-MCP-Credential", t.Credential)
		h.Set("X-MCP-Credential-Type", t.CredentialType)
	}
}

// Client sends JSON-RPC requests to MCP servers over Streamable HTTP.
type Client struct {
	HTTP    *http.Client
	Version string

	nextID   atomic.Int64
	mu       sync.Mutex
	sessions map[Key]*session
}

type session struct {
	// opening holds one token while a caller runs initialize. The others wait
	// on it and not on mu, so that their contexts can end the wait.
	opening chan struct{}

	// mu guards the fields below and is never held during a request.
	mu       sync.Mutex
	id       string
	protocol string
	ready    bool
	used     time.Time
}

// Call sends one request and returns its result. Notifications that arrive
// before the result are passed to notify when it is not nil.
func (c *Client) Call(ctx context.Context, key Key, t Target, method string, params any, notify func(json.RawMessage)) (json.RawMessage, error) {
	s := c.session(key)
	for attempt := 0; ; attempt++ {
		id, protocol, err := c.ensure(ctx, s, t)
		if err != nil {
			return nil, err
		}
		res, status, err := c.post(ctx, t, id, protocol, method, params, notify)
		if status == http.StatusNotFound && id != "" && attempt == 0 {
			// The server forgot the session, for example after a restart.
			c.reset(s, id)
			continue
		}
		if errors.Is(err, ErrRefused) {
			c.reset(s, id)
		}
		return res, err
	}
}

// Close ends the session of key on the server with an HTTP DELETE and forgets
// it. Servers that do not support client-side termination answer 405, which is
// ignored along with every other failure: the session is gone locally anyway.
func (c *Client) Close(ctx context.Context, key Key, t Target) {
	c.mu.Lock()
	s := c.sessions[key]
	delete(c.sessions, key)
	c.mu.Unlock()
	if s == nil {
		return
	}
	s.mu.Lock()
	id, protocol := s.id, s.protocol
	s.mu.Unlock()
	if id == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, t.URL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "mcp-hub")
	req.Header.Set("Mcp-Session-Id", id)
	if protocol != "" {
		req.Header.Set("Mcp-Protocol-Version", protocol)
	}
	t.SetHeaders(req.Header)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
}

func (c *Client) session(key Key) *session {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessions == nil {
		c.sessions = map[Key]*session{}
	}
	if len(c.sessions) >= sessionLimit {
		for k, s := range c.sessions {
			if time.Since(s.used) > sessionIdleTTL {
				delete(c.sessions, k)
			}
		}
	}
	s, ok := c.sessions[key]
	if !ok {
		s = &session{opening: make(chan struct{}, 1)}
		c.sessions[key] = s
	}
	s.used = time.Now()
	return s
}

func (c *Client) reset(s *session, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.id == id {
		s.ready, s.id, s.protocol = false, "", ""
	}
}

func (s *session) current() (id, protocol string, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.id, s.protocol, s.ready
}

func (c *Client) ensure(ctx context.Context, s *session, t Target) (id, protocol string, err error) {
	if id, protocol, ready := s.current(); ready {
		return id, protocol, nil
	}
	select {
	case s.opening <- struct{}{}:
		defer func() { <-s.opening }()
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
	// The caller that held the token may have opened the session.
	if id, protocol, ready := s.current(); ready {
		return id, protocol, nil
	}
	version := c.Version
	if version == "" {
		version = "dev"
	}
	params := map[string]any{
		"protocolVersion": mcp.SupportedProtocolVersions()[0],
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "mcp-hub", "version": version},
	}
	raw, hdr, status, err := c.exchange(ctx, t, "", "", "initialize", params, nil)
	if err != nil {
		return "", "", err
	}
	if status/100 != 2 {
		return "", "", fmt.Errorf("initialize: status %d", status)
	}
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", "", fmt.Errorf("initialize result: %w", err)
	}
	id = hdr.Get("Mcp-Session-Id")
	if _, _, _, err := c.exchange(ctx, t, id, res.ProtocolVersion, "notifications/initialized", nil, nil); err != nil {
		return "", "", err
	}
	s.mu.Lock()
	s.id, s.protocol, s.ready = id, res.ProtocolVersion, true
	s.mu.Unlock()
	return id, res.ProtocolVersion, nil
}

// Initialize opens the session of key if it is not open and returns the
// protocol version the server chose.
func (c *Client) Initialize(ctx context.Context, key Key, t Target) (string, error) {
	s := c.session(key)
	_, protocol, err := c.ensure(ctx, s, t)
	return protocol, err
}

func (c *Client) post(ctx context.Context, t Target, sessionID, protocol, method string, params any, notify func(json.RawMessage)) (json.RawMessage, int, error) {
	raw, _, status, err := c.exchange(ctx, t, sessionID, protocol, method, params, notify)
	return raw, status, err
}

// exchange sends a request, or a notification when method starts with
// "notifications/", and reads the answer.
func (c *Client) exchange(ctx context.Context, t Target, sessionID, protocol, method string, params any, notify func(json.RawMessage)) (json.RawMessage, http.Header, int, error) {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	isNotification := strings.HasPrefix(method, "notifications/")
	var id int64
	if !isNotification {
		id = c.nextID.Add(1)
		msg["id"] = id
	}
	if params != nil {
		msg["params"] = params
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(body))
	if err != nil {
		return nil, nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", "mcp-hub")
	t.SetHeaders(req.Header)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	if protocol != "" {
		req.Header.Set("Mcp-Protocol-Version", protocol)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, resp.Header, resp.StatusCode, &RefusedError{Status: resp.StatusCode}
	case resp.StatusCode/100 != 2:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, resp.Header, resp.StatusCode, fmt.Errorf("%s: status %d", method, resp.StatusCode)
	case isNotification:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, resp.Header, resp.StatusCode, nil
	}

	want, _ := json.Marshal(id)
	var result json.RawMessage
	handle := func(data []byte) (done bool, err error) {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Result json.RawMessage `json:"result"`
			Error  *RPCError       `json:"error"`
		}
		if err := json.Unmarshal(data, &m); err != nil {
			return false, fmt.Errorf("%s: malformed message: %w", method, err)
		}
		switch {
		case m.Method != "" && len(m.ID) == 0:
			if notify != nil {
				notify(append(json.RawMessage(nil), data...))
			}
			return false, nil
		case m.Method != "":
			// A request from the server (sampling, roots) has nobody to answer it here.
			return false, nil
		case !bytes.Equal(bytes.TrimSpace(m.ID), want):
			return false, nil
		case m.Error != nil:
			return true, m.Error
		}
		result = m.Result
		return true, nil
	}

	mediaType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	if strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream") {
		err = readEvents(resp.Body, handle)
	} else {
		var data []byte
		data, err = io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
		switch {
		case err != nil:
		case len(data) > MaxResponseBytes:
			err = fmt.Errorf("%s: response is larger than %d bytes", method, MaxResponseBytes)
		default:
			var done bool
			if done, err = handle(data); err == nil && !done {
				err = fmt.Errorf("%s: response does not answer the request", method)
			}
		}
	}
	if err != nil {
		return nil, resp.Header, resp.StatusCode, err
	}
	if result == nil {
		return nil, resp.Header, resp.StatusCode, fmt.Errorf("%s: the stream ended without a result", method)
	}
	return result, resp.Header, resp.StatusCode, nil
}

// readEvents calls handle with the data of every event until it reports done.
func readEvents(r io.Reader, handle func([]byte) (bool, error)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), MaxResponseBytes)
	var data []byte
	flush := func() (bool, error) {
		if len(data) == 0 {
			return false, nil
		}
		d := data
		data = nil
		return handle(d)
	}
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			if done, err := flush(); done || err != nil {
				return err
			}
			continue
		}
		if rest, ok := strings.CutPrefix(line, "data:"); ok {
			if len(data) > 0 {
				data = append(data, '\n')
			}
			data = append(data, strings.TrimPrefix(rest, " ")...)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	_, err := flush()
	return err
}
