// Package mcp relays Streamable HTTP traffic between AI clients and the MCP
// servers registered in the database. It authenticates the client, picks the
// credential of that user for that server, and streams the answer back.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/calllog"
	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/intermediary"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
	"github.com/aiwcorpo/mcp-hub/internal/oauth"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/upstream"
)

// MaxRequestBytes bounds the body of one JSON-RPC request sent to a server.
const MaxRequestBytes = 4 << 20

// JSON-RPC error code returned when the user has not connected an account.
const codeNotConnected = -32001

// JSON-RPC error code returned when a server cannot be reached for lack of an intermediary token.
const codeUnavailable = -32002

// Headers copied from the client request to the server. Everything else,
// Authorization, Cookie and X-Forwarded-* included, is dropped on purpose.
var forwardedRequestHeaders = []string{
	"Accept",
	"Content-Type",
	"Mcp-Session-Id",
	"Mcp-Protocol-Version",
	"Last-Event-Id",
	"X-Request-Id",
}

// relayedResponseHeaders are the headers of a server's answer that reach the
// AI client. Anything else a server or a gateway in front of it sets (cookies,
// challenges, HSTS, Alt-Svc, CORS, infrastructure ids) would otherwise apply to
// the origin of the hub.
var relayedResponseHeaders = []string{
	"Allow",
	"Cache-Control",
	"Content-Encoding",
	"Content-Length",
	"Content-Type",
	"Mcp-Protocol-Version",
	"Mcp-Session-Id",
	"Retry-After",
}

// TokenVerifier validates the bearer token of an AI client.
type TokenVerifier interface {
	VerifyAccessToken(ctx context.Context, raw string) (*access.Principal, error)
}

// ServerLookup finds registered servers.
type ServerLookup interface {
	GetServer(ctx context.Context, id string) (store.Server, error)
	ListServers(ctx context.Context) ([]store.Server, error)
}

// PATSource returns the personal access token of a user for a server.
type PATSource interface {
	GetPAT(ctx context.Context, userSub string, srv store.Server) (string, error)
}

// OAuthSource gives the access token of a user on a server of kind oauth.
type OAuthSource interface {
	AccessToken(ctx context.Context, srv store.Server, userSub string) (string, error)
	// Refresh is asked for a new token after the server rejected the old one.
	Refresh(ctx context.Context, srv store.Server, userSub, rejected string) (string, error)
}

// IntermediarySource gives the token of the intermediary in front of a server.
type IntermediarySource interface {
	Token(ctx context.Context, srv store.Server) (string, error)
	Invalidate(serverID, sent string)
}

// Gateway serves /mcp/<server> and /mcp.
type Gateway struct {
	// Verifier is nil while no identity provider is configured; every request
	// is then refused with 503.
	Verifier TokenVerifier
	Servers  ServerLookup
	PATs     PATSource
	// OAuth is needed only for servers of kind oauth.
	OAuth OAuthSource
	// Intermediary is needed only for servers that have one.
	Intermediary IntermediarySource
	// Guard judges every address the gateway connects to. Nil means the
	// strictest policy: no loopback, no own networks.
	Guard *netguard.Policy
	// Catalog holds the classes of tools; the gateway refuses to run without it.
	Catalog   *access.Catalog
	Calls     *calllog.Recorder
	PublicURL string
	Version   string
	Log       *slog.Logger

	// listTimeout bounds listing the tools of one server on the aggregated
	// endpoint. Zero means defaultListTimeout.
	listTimeout time.Duration

	proxy *httputil.ReverseProxy
	// client is the hub's own MCP client of the aggregated endpoint.
	client *upstream.Client
}

type proxiedKey struct{}

type proxied struct {
	target *url.URL
	// auth carries the credential headers; its URL is unused here.
	auth     upstream.Target
	serverID string
	// intermediary is set when auth.Authorization holds a token of the
	// intermediary, which a 401 invalidates.
	intermediary bool
	// refresh returns the target to retry with after the server answered 401
	// to sent. It is nil unless the server uses OAuth.
	refresh func(ctx context.Context, sent upstream.Target) (upstream.Target, bool)
	role    access.Role
	method  string
	msg     rpcMessage
	// refused is set when the server refused the credentials and the answer
	// was rewritten into one that looks like a success to the status code.
	refused *bool
}

// NewGateway wires the dependencies and the reverse proxy.
func NewGateway(g Gateway) *Gateway {
	gw := g
	if gw.Guard == nil {
		gw.Guard, _ = netguard.New(netguard.Options{})
	}
	transport := gw.Guard.Transport()
	if gw.Version == "" {
		gw.Version = "dev"
	}
	if gw.listTimeout == 0 {
		gw.listTimeout = defaultListTimeout
	}
	gw.client = &upstream.Client{HTTP: &http.Client{Transport: transport, CheckRedirect: netguard.SameOriginRedirect}, Version: gw.Version}
	gw.proxy = &httputil.ReverseProxy{
		Transport:     refreshTransport{base: transport},
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			up := pr.In.Context().Value(proxiedKey{}).(proxied)
			out := pr.Out
			out.URL.Scheme = up.target.Scheme
			out.URL.Host = up.target.Host
			out.URL.Path = up.target.Path
			out.URL.RawPath = up.target.RawPath
			out.URL.RawQuery = ""
			out.Host = up.target.Host
			if up.method != http.MethodPost {
				out.Body, out.ContentLength = http.NoBody, 0
			}

			header := make(http.Header, len(forwardedRequestHeaders)+4)
			for _, name := range forwardedRequestHeaders {
				if v := pr.In.Header.Values(name); len(v) > 0 {
					header[http.CanonicalHeaderKey(name)] = v
				}
			}
			up.auth.SetHeaders(header)
			header.Set("User-Agent", "mcp-hub")
			out.Header = header
		},
		ModifyResponse: func(resp *http.Response) error {
			for name := range resp.Header {
				if !slices.Contains(relayedResponseHeaders, name) {
					resp.Header.Del(name)
				}
			}
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				// A rejected PAT is not a problem with the hub token: a 401 would
				// make the client restart its own sign-in.
				up, _ := resp.Request.Context().Value(proxiedKey{}).(proxied)
				if resp.StatusCode == http.StatusUnauthorized {
					gw.dropIntermediaryToken(up.serverID, up.intermediary, up.auth)
				}
				gw.rewriteUpstreamRefusal(resp, up)
				return nil
			}
			if up, ok := resp.Request.Context().Value(proxiedKey{}).(proxied); ok &&
				up.method == http.MethodPost && up.msg.Method == "tools/list" && resp.StatusCode == http.StatusOK {
				return gw.filterToolsList(resp, up)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			if r.Context().Err() != nil {
				return
			}
			gw.Log.Warn("upstream request failed", "path", r.URL.Path, "request_id", r.Header.Get("X-Request-Id"), "err", err)
			writeError(w, http.StatusBadGateway, "upstream unavailable")
		},
	}
	return &gw
}

func (g *Gateway) resourceMetadataURL() string {
	return g.PublicURL + "/.well-known/oauth-protected-resource"
}

// authenticate returns the principal or writes the refusal itself.
func (g *Gateway) authenticate(w http.ResponseWriter, r *http.Request) (*access.Principal, bool) {
	if g.Verifier == nil {
		writeError(w, http.StatusServiceUnavailable, "no identity provider is configured")
		return nil, false
	}
	challenge := `Bearer resource_metadata="` + g.resourceMetadataURL() + `"`
	scheme, raw, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(raw) == "" {
		w.Header().Set("WWW-Authenticate", challenge)
		writeError(w, http.StatusUnauthorized, "missing bearer token")
		return nil, false
	}
	p, err := g.Verifier.VerifyAccessToken(r.Context(), strings.TrimSpace(raw))
	switch {
	case err == nil:
		return p, true
	case errors.Is(err, access.ErrInvalidToken):
		g.Log.Info("mcp: token refused", "err", err, "request_id", r.Header.Get("X-Request-Id"))
		w.Header().Set("WWW-Authenticate", challenge+`, error="invalid_token"`)
		writeError(w, http.StatusUnauthorized, "invalid token")
	default:
		g.Log.Error("mcp: identity provider unavailable", "err", err)
		writeError(w, http.StatusServiceUnavailable, "identity provider unavailable")
	}
	return nil, false
}

// ServeServer serves /mcp/<server>.
func (g *Gateway) ServeServer(w http.ResponseWriter, r *http.Request) {
	p, ok := g.authenticate(w, r)
	if !ok {
		return
	}
	id := r.PathValue("server")
	srv, err := g.Servers.GetServer(r.Context(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		g.Log.Error("mcp: server lookup failed", "server", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// A server the caller has no group for is reported like one that does not exist.
	if err != nil || p.RoleFor(id) == access.RoleNone {
		writeError(w, http.StatusNotFound, "no such server")
		return
	}

	role := p.RoleFor(id)
	var msg rpcMessage
	switch r.Method {
	case http.MethodPost:
		var ok bool
		if msg, ok = g.readMessage(w, r); !ok {
			return
		}
	case http.MethodGet, http.MethodDelete:
		// Streamable HTTP defines no body for these methods; Rewrite drops it.
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// GET and DELETE carry no message; the role on the server is all they need.
	var class access.Role
	if r.Method == http.MethodPost {
		var denied *denial
		var err error
		class, denied, err = g.authorize(r.Context(), id, role, msg)
		if err != nil {
			g.Log.Error("mcp: cannot check the tool class", "server", id, "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if denied != nil {
			g.writeDenied(w, msg, denied)
			g.recordCall(r, p, id, msg, class, "denied", 0)
			return
		}
	}

	target, err := url.Parse(srv.URL)
	if err != nil {
		g.Log.Error("mcp: stored server URL is invalid", "server", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	up := proxied{target: target, serverID: id, role: role, method: r.Method, msg: msg}
	auth, err := g.upstreamTarget(r.Context(), p, srv)
	switch {
	case errors.Is(err, credentials.ErrNotConnected):
		g.writeNotConnected(w, r, id, msg)
		g.recordCall(r, p, id, msg, class, "not_connected", 0)
		return
	case errors.Is(err, oauth.ErrRefreshFailed):
		g.Log.Warn("mcp: cannot refresh the OAuth token", "server", id, "err", err)
		g.writeRefreshFailed(w, r, id, msg)
		g.recordCall(r, p, id, msg, class, "refresh_failed", 0)
		return
	case isIntermediaryFailure(err):
		g.Log.Warn("mcp: no token from the intermediary", "server", id, "err", err)
		g.writeIntermediaryUnavailable(w, r, id, msg)
		g.recordCall(r, p, id, msg, class, "intermediary_unavailable", 0)
		return
	case err != nil:
		g.Log.Error("mcp: cannot read credential", "server", id, "err", err)
		writeError(w, http.StatusBadGateway, "credential store unavailable")
		return
	}
	up.auth, up.intermediary = auth, srv.Intermediary.Enabled()
	if srv.CredentialKind == store.KindOAuth {
		renewedIntermediary := false
		up.refresh = func(ctx context.Context, sent upstream.Target) (upstream.Target, bool) {
			// The 401 may come from the intermediary, not from the user's
			// token: renew its token first and leave the user's refresh token
			// alone unless that retry is refused as well.
			if srv.Intermediary.Enabled() && !renewedIntermediary && g.Intermediary != nil {
				renewedIntermediary = true
				g.dropIntermediaryToken(srv.ID, true, sent)
				if tok, err := g.Intermediary.Token(ctx, srv); err == nil && tok != sent.BearerToken() {
					next := sent
					next.Authorization = "Bearer " + tok
					return next, true
				}
			}
			return g.refreshedTarget(ctx, p, srv, sent)
		}
	}

	refused := false
	up.refused = &refused
	start := time.Now()
	rec := &statusRecorder{ResponseWriter: w}
	finished := false
	// Deferred because the proxy panics with http.ErrAbortHandler when the
	// client or the server goes away mid-answer, and the server may have run
	// the tool by then.
	defer func() {
		status := statusText(rec.status)
		switch {
		case refused:
			status = "refused"
		case !finished, rec.status == 0 && r.Context().Err() != nil:
			status = "aborted"
		}
		g.recordCall(r, p, id, msg, class, status, time.Since(start))
	}()
	g.proxy.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), proxiedKey{}, up)))
	finished = true
}

// upstreamTarget lays out the credential headers for a server: the user's
// credential, the token of the intermediary, or both (see upstream.NewTarget).
func (g *Gateway) upstreamTarget(ctx context.Context, p *access.Principal, srv store.Server) (upstream.Target, error) {
	var userToken, userType, interToken string
	switch srv.CredentialKind {
	case store.KindPAT:
		pat, err := g.PATs.GetPAT(ctx, p.Subject, srv)
		if err != nil {
			return upstream.Target{}, err
		}
		userToken, userType = pat, upstream.CredentialTypeSecret
	case store.KindOAuth:
		if g.OAuth == nil {
			return upstream.Target{}, errors.New("server uses OAuth but the gateway has no token source")
		}
		tok, err := g.OAuth.AccessToken(ctx, srv, p.Subject)
		if err != nil {
			return upstream.Target{}, err
		}
		userToken, userType = tok, upstream.CredentialTypeOAuth
	}
	if srv.Intermediary.Enabled() {
		if g.Intermediary == nil {
			return upstream.Target{}, errors.New("server has an intermediary but the gateway has no token source")
		}
		tok, err := g.Intermediary.Token(ctx, srv)
		if err != nil {
			return upstream.Target{}, err
		}
		interToken = tok
	}
	return upstream.NewTarget(srv.URL, interToken, userToken, userType), nil
}

// refreshedTarget asks for a new user token after the server answered 401 to
// the one in sent. The bool is false when there is nothing new to retry with.
func (g *Gateway) refreshedTarget(ctx context.Context, p *access.Principal, srv store.Server, sent upstream.Target) (upstream.Target, bool) {
	if g.OAuth == nil {
		return sent, false
	}
	rejected := sent.BearerToken()
	if srv.Intermediary.Enabled() {
		rejected = sent.Credential
	}
	tok, err := g.OAuth.Refresh(ctx, srv, p.Subject, rejected)
	if err != nil || tok == "" || tok == rejected {
		if err != nil && !errors.Is(err, oauth.ErrNotRefreshed) {
			g.Log.Warn("mcp: OAuth token not refreshed after a 401", "server", srv.ID, "err", err)
		}
		return sent, false
	}
	next := sent
	if srv.Intermediary.Enabled() {
		next.Credential = tok
	} else {
		next.Authorization = "Bearer " + tok
	}
	return next, true
}

// refreshTransport retries a request once with a refreshed user token when
// the server answers 401. The body is replayed from memory, which is safe
// because the gateway has already bounded it to MaxRequestBytes.
type refreshTransport struct{ base http.RoundTripper }

func (t refreshTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	up, _ := req.Context().Value(proxiedKey{}).(proxied)
	if up.refresh == nil {
		return t.base.RoundTrip(req)
	}
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		body, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	send := func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		if body != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		return t.base.RoundTrip(r)
	}
	resp, err := send(req)
	sent := up.auth
	// Two retries at most: one with a new intermediary token, one with a
	// refreshed user token.
	for attempt := 0; attempt < 2 && err == nil && resp.StatusCode == http.StatusUnauthorized; attempt++ {
		next, ok := up.refresh(req.Context(), sent)
		if !ok {
			return resp, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		retry := req.Clone(req.Context())
		next.SetHeaders(retry.Header)
		sent = next
		resp, err = send(retry)
	}
	return resp, err
}

// isIntermediaryFailure tells a failed token fetch or a misconfigured
// intermediary (no stored secret) from a failure of the vault itself.
func isIntermediaryFailure(err error) bool {
	var fe *intermediary.FetchError
	return errors.As(err, &fe) ||
		errors.Is(err, credentials.ErrNoIntermediarySecret) ||
		errors.Is(err, credentials.ErrBindingMismatch) ||
		errors.Is(err, intermediary.ErrNotConfigured)
}

// dropIntermediaryToken forgets the cached token after the intermediary
// answered 401 to it.
func (g *Gateway) dropIntermediaryToken(serverID string, used bool, sent upstream.Target) {
	if used && g.Intermediary != nil {
		g.Intermediary.Invalidate(serverID, sent.BearerToken())
	}
}

// readMessage reads and decodes the body of a POST. It writes the refusal
// itself and leaves a request body that the proxy can send on.
func (g *Gateway) readMessage(w http.ResponseWriter, r *http.Request) (rpcMessage, bool) {
	if r.ContentLength > MaxRequestBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return rpcMessage{}, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return rpcMessage{}, false
		}
		writeError(w, http.StatusBadRequest, "cannot read request body")
		return rpcMessage{}, false
	}
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && trimmed[0] == '[' {
		writeError(w, http.StatusBadRequest, "JSON-RPC batches are not supported")
		return rpcMessage{}, false
	}
	msg, err := decodeMessage(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON-RPC message: "+err.Error())
		return rpcMessage{}, false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return msg, true
}

// writeDenied answers a request the role does not allow. A tools/call gets a
// tool error that the model can read, other requests a JSON-RPC error.
func (g *Gateway) writeDenied(w http.ResponseWriter, msg rpcMessage, d *denial) {
	switch {
	case msg.isNotification():
		w.WriteHeader(http.StatusAccepted)
	case msg.Method == "tools/call":
		writeJSON(w, toolError(msg.ID, d.text))
	default:
		writeJSON(w, rpcError(msg.ID, d.code, d.text))
	}
}

func statusText(code int) string {
	if code == 0 || (code >= 200 && code < 400) {
		return "ok"
	}
	return "http_" + http.StatusText(code)
}

func (g *Gateway) recordCall(r *http.Request, p *access.Principal, serverID string, msg rpcMessage, class access.Role, status string, took time.Duration) {
	if msg.Method != "tools/call" || g.Calls == nil {
		return
	}
	g.Calls.Call(r.Context(), store.Call{
		UserSub: p.Subject, UserName: p.DisplayName(), ServerID: serverID, Tool: msg.Name, Class: class.String(),
		Status: status, DurationMS: took.Milliseconds(), RequestID: r.Header.Get("X-Request-Id"),
		ArgsSHA256: calllog.ArgsHash(msg.Arguments),
	})
}

// rewriteUpstreamRefusal replaces a 401 or 403 from the server by an answer
// that tells the user to check the connection in the portal. A tools/call gets
// a tool error, other requests get 502.
func (g *Gateway) rewriteUpstreamRefusal(resp *http.Response, up proxied) {
	status := resp.StatusCode
	g.Log.Info("mcp: upstream refused the credential", "server", up.serverID, "status", status)
	if up.refused != nil {
		*up.refused = true
	}
	text := "Server " + up.serverID + " refused your credentials. Check or replace your token in the portal: " +
		g.PublicURL + "/connections/" + up.serverID
	if up.refresh != nil {
		text = "Server " + up.serverID + " refused your access token and refreshing it did not help. Connect your account again in the portal: " +
			g.PublicURL + "/connections/" + up.serverID
	}

	var body []byte
	switch {
	case up.method == http.MethodPost && len(up.msg.ID) > 0 && up.msg.Method == "tools/call":
		body, _ = json.Marshal(toolError(up.msg.ID, text))
		resp.StatusCode = http.StatusOK
	case up.method == http.MethodPost && len(up.msg.ID) > 0:
		body, _ = json.Marshal(rpcError(up.msg.ID, codeNotConnected, text))
		resp.StatusCode = http.StatusOK
	default:
		body, _ = json.Marshal(map[string]string{"error": text})
		resp.StatusCode = http.StatusBadGateway
	}
	resp.Status = strconv.Itoa(resp.StatusCode) + " " + http.StatusText(resp.StatusCode)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Range")
}

func (g *Gateway) writeIntermediaryUnavailable(w http.ResponseWriter, r *http.Request, serverID string, msg rpcMessage) {
	text := "Server " + serverID + " is unavailable: its intermediary did not issue an access token. An administrator can see the reason in the connection test of the server."
	switch {
	case r.Method != http.MethodPost:
		writeError(w, http.StatusBadGateway, text)
	case msg.isNotification():
		writeError(w, http.StatusBadGateway, text)
	case msg.Method == "tools/call":
		writeJSON(w, toolError(msg.ID, text))
	default:
		writeJSON(w, rpcError(msg.ID, codeUnavailable, text))
	}
}

func (g *Gateway) writeRefreshFailed(w http.ResponseWriter, r *http.Request, serverID string, msg rpcMessage) {
	text := "Your connection to server " + serverID + " could not be renewed right now. Try again in a moment, or connect your account again in the portal: " +
		g.PublicURL + "/connections/" + serverID
	switch {
	case r.Method != http.MethodPost, msg.isNotification():
		writeError(w, http.StatusBadGateway, text)
	case msg.Method == "tools/call":
		writeJSON(w, toolError(msg.ID, text))
	default:
		writeJSON(w, rpcError(msg.ID, codeUnavailable, text))
	}
}

func (g *Gateway) writeNotConnected(w http.ResponseWriter, r *http.Request, serverID string, msg rpcMessage) {
	text := "You have not connected your account for server " + serverID + ". Connect it in the portal: " +
		g.PublicURL + "/connections/" + serverID
	switch {
	case r.Method != http.MethodPost:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": text})
	case msg.isNotification():
		w.WriteHeader(http.StatusAccepted)
	case msg.Method == "tools/call":
		writeJSON(w, toolError(msg.ID, text))
	default:
		writeJSON(w, rpcError(msg.ID, codeNotConnected, text))
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the real writer to flush SSE.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// toolError is the answer to a tools/call that failed in a way the model should read.
func toolError(id json.RawMessage, text string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
		"content": []map[string]string{{"type": "text", "text": text}},
		"isError": true,
	}}
}

func rpcError(id json.RawMessage, code int, text string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": text}}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
