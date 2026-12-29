// Package intermediary fetches and caches the access token that an
// intermediary (an API gateway or reverse proxy in front of an MCP server)
// wants in Authorization, with OAuth 2.0 client credentials.
package intermediary

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	maxResponseBytes = 64 << 10
	maxTokenBytes    = 8192
	maxTTL           = time.Hour
	tokenSkew        = 30 * time.Second
	minTTL           = 10 * time.Second
	// failureBackoff keeps a wrong secret or a down endpoint from turning
	// every call of every user into a request to the token endpoint.
	failureBackoff = 10 * time.Second
	// FetchTimeout bounds one request to the token endpoint.
	FetchTimeout  = 5 * time.Second
	defaultExpiry = 60
	maxExpiry     = 86400
)

// Config is what a token request needs.
type Config struct {
	TokenURL     string
	ClientID     string
	ClientSecret string
	Scope        string
	Audience     string
}

func (c Config) fingerprint() string {
	h := sha256.New()
	for _, f := range []string{c.TokenURL, c.ClientID, c.ClientSecret, c.Scope, c.Audience} {
		h.Write([]byte(f))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Failure kinds of FetchError.
const (
	// KindRequest: the endpoint could not be reached or did not answer in time.
	KindRequest = "request"
	// KindRejected: the endpoint answered with a status other than 200.
	KindRejected = "rejected"
	// KindInvalid: the answer was 200 but not a usable token response.
	KindInvalid = "invalid"
)

// FetchError is a failed token request. Err is the transport error for
// KindRequest, so that callers can tell DNS, TLS and refused-address causes apart.
type FetchError struct {
	Kind   string
	Status int
	Detail string
	Err    error
}

func (e *FetchError) Error() string {
	switch e.Kind {
	case KindRejected:
		return fmt.Sprintf("token endpoint answered %d%s", e.Status, suffix(e.Detail))
	case KindInvalid:
		return "token endpoint answer is not a token response: " + e.Detail
	}
	return "token request failed: " + e.Err.Error()
}

func suffix(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

func (e *FetchError) Unwrap() error { return e.Err }

// Token is an access token with the lifetime the endpoint announced.
type Token struct {
	Value     string
	ExpiresIn time.Duration
}

// TTL is how long the hub uses a token: min(expires_in, 3600 s) - 30 s, at
// least 10 s.
func TTL(expiresIn time.Duration) time.Duration {
	return min(max(minTTL, min(expiresIn, maxTTL)-tokenSkew), expiresIn)
}

// Fetch requests one token. Nothing is cached.
func Fetch(ctx context.Context, hc *http.Client, cfg Config) (Token, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()

	form := url.Values{"grant_type": {"client_credentials"}}
	if cfg.Scope != "" {
		form.Set("scope", cfg.Scope)
	}
	if cfg.Audience != "" {
		form.Set("audience", cfg.Audience)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Token{}, &FetchError{Kind: KindRequest, Err: err}
	}
	req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(cfg.ClientSecret))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mcp-hub")

	resp, err := hc.Do(req)
	if err != nil {
		return Token{}, &FetchError{Kind: KindRequest, Err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return Token{}, &FetchError{Kind: KindRequest, Err: err}
	}
	if resp.StatusCode != http.StatusOK {
		return Token{}, &FetchError{Kind: KindRejected, Status: resp.StatusCode, Detail: oauthError(body)}
	}
	if len(body) > maxResponseBytes {
		return Token{}, &FetchError{Kind: KindInvalid, Detail: "longer than 64 KiB"}
	}
	return parseToken(body)
}

// oauthError returns the error code of an RFC 6749 error response, which is
// short and safe to show, or nothing.
func oauthError(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || len(e.Error) > 64 {
		return ""
	}
	for _, r := range e.Error {
		if r < 0x21 || r > 0x7e {
			return ""
		}
	}
	return e.Error
}

func parseToken(body []byte) (Token, error) {
	var in struct {
		AccessToken string       `json:"access_token"`
		TokenType   string       `json:"token_type"`
		ExpiresIn   *json.Number `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Token{}, &FetchError{Kind: KindInvalid, Detail: "not a JSON object with string fields"}
	}
	if n := len(in.AccessToken); n == 0 || n > maxTokenBytes {
		return Token{}, &FetchError{Kind: KindInvalid, Detail: "access_token is missing or longer than 8192 characters"}
	}
	for _, r := range in.AccessToken {
		if r < 0x21 || r > 0x7e {
			return Token{}, &FetchError{Kind: KindInvalid, Detail: "access_token has characters that cannot go into a header"}
		}
	}
	if !strings.EqualFold(in.TokenType, "bearer") {
		return Token{}, &FetchError{Kind: KindInvalid, Detail: `token_type is not "Bearer"`}
	}
	expires := defaultExpiry
	if in.ExpiresIn != nil {
		n, err := strconv.Atoi(in.ExpiresIn.String())
		if err != nil || n < 1 || n > maxExpiry {
			return Token{}, &FetchError{Kind: KindInvalid, Detail: "expires_in is not an integer from 1 to 86400"}
		}
		expires = n
	}
	return Token{Value: in.AccessToken, ExpiresIn: time.Duration(expires) * time.Second}, nil
}

type entry struct {
	fingerprint string
	token       string
	issued      time.Time
	expires     time.Time
	failedAt    time.Time
	failure     error
}

// Tokens caches tokens per server, one fetch at a time per server.
type Tokens struct {
	HTTP *http.Client
	// Now is time.Now unless a test sets it.
	Now func() time.Time

	mu      sync.Mutex
	entries map[string]*entry
	flight  singleflight.Group
}

func (t *Tokens) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// Token returns the cached token of the server, or fetches one. Parallel
// callers wait for one fetch. After a failed fetch the same error is returned
// for ten seconds without asking the endpoint again.
func (t *Tokens) Token(ctx context.Context, serverID string, cfg Config) (string, error) {
	fp := cfg.fingerprint()
	t.mu.Lock()
	e := t.entries[serverID]
	if e != nil && e.fingerprint != fp {
		delete(t.entries, serverID)
		e = nil
	}
	if e != nil {
		switch now := t.now(); {
		case e.token != "" && now.Before(e.expires):
			tok := e.token
			t.mu.Unlock()
			return tok, nil
		case e.failure != nil && now.Sub(e.failedAt) < failureBackoff:
			err := e.failure
			t.mu.Unlock()
			return "", err
		}
	}
	t.mu.Unlock()

	ch := t.flight.DoChan(serverID+"\x00"+fp, func() (any, error) {
		// The fetch belongs to every waiter, so the cancellation of the one
		// that started it must not abort it.
		tok, err := Fetch(context.WithoutCancel(ctx), t.HTTP, cfg)
		t.mu.Lock()
		defer t.mu.Unlock()
		if err != nil {
			t.entries = ensure(t.entries)
			t.entries[serverID] = &entry{fingerprint: fp, failedAt: t.now(), failure: err}
			return "", err
		}
		t.entries = ensure(t.entries)
		t.entries[serverID] = &entry{fingerprint: fp, token: tok.Value, issued: t.now(), expires: t.now().Add(TTL(tok.ExpiresIn))}
		return tok.Value, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return "", r.Err
		}
		return r.Val.(string), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func ensure(m map[string]*entry) map[string]*entry {
	if m == nil {
		return map[string]*entry{}
	}
	return m
}

// Invalidate drops the cached token of the server when it is the one that was
// sent, after the intermediary answered 401 to it. A newer token that another
// request fetched meanwhile stays, and so does a token issued less than
// failureBackoff ago: the 401 may be the backend refusing one user's
// credential, and dropping the token each time would let that user drive the
// token endpoint into its rate limit.
func (t *Tokens) Invalidate(serverID, sent string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e := t.entries[serverID]; e != nil && e.token != "" && e.token == sent && t.now().Sub(e.issued) >= failureBackoff {
		e.token = ""
	}
}

// Forget drops everything known about the server, after its configuration
// changed or it was deleted.
func (t *Tokens) Forget(serverID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, serverID)
}

// ErrNotConfigured means the server has no intermediary.
var ErrNotConfigured = errors.New("server has no intermediary")
