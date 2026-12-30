package web_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aiwcorpo/mcp-hub/e2e/oauthstub"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

const (
	oauthClientID     = "hub-client"
	oauthClientSecret = "hub-client-secret"
	oauthRedirect     = "https://hub.test/oauth/callback/ossys"
)

// portal is a browser with a portal session, made without the OIDC dance.
type portal struct {
	h      *hub
	cookie string
	csrf   string
}

func (h *hub) portalSession(t *testing.T, sub string, groups ...string) *portal {
	t.Helper()
	id := "session-of-" + sub
	sum := sha256.Sum256([]byte(id))
	err := h.st.CreateSession(t.Context(), store.Session{
		IDHash: hex.EncodeToString(sum[:]), Subject: sub, Name: sub, Groups: groups, CSRFToken: "csrf-" + sub,
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &portal{h: h, cookie: id, csrf: "csrf-" + sub}
}

func (p *portal) do(t *testing.T, method, path string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var rd io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, p.h.srv.URL+path, rd)
	req.Header.Set("Cookie", "__Host-mcp_hub_session="+p.cookie)
	req.Header.Set("X-CSRF-Token", p.csrf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// authorize runs the connect flow as the user's browser would and returns the
// redirect of the callback.
func (p *portal) connect(t *testing.T, serverID string, stub *httptest.Server) *http.Response {
	t.Helper()
	resp, body := p.do(t, http.MethodPost, "/api/v1/servers/"+serverID+"/oauth/authorize", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize = %d %v", resp.StatusCode, body)
	}
	authURL, _ := body["authorizationUrl"].(string)
	if !strings.HasPrefix(authURL, stub.URL+"/authorize?") {
		t.Fatalf("authorization URL = %q", authURL)
	}
	toAS, err := noRedirect.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	toAS.Body.Close()
	return p.callback(t, toAS.Header.Get("Location"))
}

// callback follows the redirect of the authorization server to the hub.
func (p *portal) callback(t *testing.T, location string) *http.Response {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(u.Path, "/oauth/callback/") {
		t.Fatalf("authorization server redirected to %q", location)
	}
	req, _ := http.NewRequest(http.MethodGet, p.h.srv.URL+u.RequestURI(), nil)
	req.Header.Set("Cookie", "__Host-mcp_hub_session="+p.cookie)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

type oauthEnv struct {
	h      *hub
	stub   *oauthstub.Stub
	as     *httptest.Server
	reader *portal
	// tokens of the identity provider, for calls to /mcp
	adminTok, readerTok string
}

func newOAuthEnv(t *testing.T, expiresIn int, tune ...func(*oauthstub.Config)) *oauthEnv {
	t.Helper()
	h := newHub(t, sampleUpstream(), true)
	stubCfg := oauthstub.Config{ClientID: oauthClientID, ClientSecret: oauthClientSecret, RedirectURI: oauthRedirect, ExpiresIn: expiresIn, Scope: "mcp.read"}
	for _, f := range tune {
		f(&stubCfg)
	}
	stub := oauthstub.New(stubCfg)
	as := httptest.NewServer(stub)
	t.Cleanup(as.Close)
	e := &oauthEnv{h: h, stub: stub, as: as, adminTok: h.token(t, "hub-admin", "mcp-admin"), readerTok: h.token(t, "hub-reader", "mcp-ossys-write")}
	e.reader = h.portalSession(t, "sub-hub-reader", "mcp-ossys-write")

	status, body := h.api(t, e.adminTok, http.MethodPost, "/api/v1/servers", map[string]any{
		"id": "ossys", "displayName": "OAuth system", "url": as.URL + "/mcp", "credentialKind": "oauth",
		"oauth": map[string]any{"clientId": oauthClientID, "clientSecret": oauthClientSecret},
	})
	if status != http.StatusCreated {
		t.Fatalf("create = %d %v", status, body)
	}
	if raw, _ := json.Marshal(body); strings.Contains(string(raw), oauthClientSecret) {
		t.Fatal("the client secret came back in the response")
	}
	cfg, _ := body["oauth"].(map[string]any)
	if cfg["issuer"] != as.URL || cfg["issParameterSupported"] != stubCfg.IssParameter {
		t.Fatalf("discovered issuer = %v %v", cfg["issuer"], cfg["issParameterSupported"])
	}
	if cfg["authorizationUrl"] != as.URL+"/authorize" || cfg["tokenUrl"] != as.URL+"/token" || cfg["resource"] != as.URL+"/mcp" ||
		cfg["scope"] != "mcp.read" || cfg["redirectUri"] != oauthRedirect {
		t.Fatalf("discovered configuration = %v", cfg)
	}
	h.seedToolsFor(t, "ossys")
	return e
}

// greet calls the tool on the relay path with a fresh MCP session, as a user
// would after opening a new chat. A refusal at initialize comes back as text.
func (e *oauthEnv) greet(t *testing.T) string {
	t.Helper()
	return e.greetAs(t, e.readerTok)
}

func (e *oauthEnv) greetAs(t *testing.T, token string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	s, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: e.h.srv.URL + "/mcp/ossys", HTTPClient: e.h.client(token), DisableStandaloneSSE: true}, nil)
	if err != nil {
		return "connect failed: " + err.Error()
	}
	defer s.Close()
	text, isErr := callText(t, s, "greet", map[string]any{"name": "hub"})
	if isErr {
		return "tool error: " + text
	}
	return text
}

// greetRaw sends a tools/call without a session, which is enough to see the
// answer for a user who has no connection.
func (e *oauthEnv) greetRaw(t *testing.T) string {
	t.Helper()
	_, out := rawCall(t, e.h, e.readerTok, "/mcp/ossys", nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"greet","arguments":{"name":"hub"}}}`)
	return out
}

func (e *oauthEnv) greetAggregated(t *testing.T) string {
	t.Helper()
	_, out := rawCall(t, e.h, e.readerTok, "/mcp", nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ossys__greet","arguments":{"name":"hub"}}}`)
	return out
}

func (e *oauthEnv) connected(t *testing.T, p *portal) bool {
	t.Helper()
	resp, body := p.do(t, http.MethodGet, "/api/v1/servers/ossys/credential", nil)
	if resp.StatusCode != http.StatusOK || body["kind"] != "oauth" {
		t.Fatalf("credential status = %d %v", resp.StatusCode, body)
	}
	return body["connected"] == true
}

const connectionsLink = "https://hub.test/connections/ossys"

func TestOAuthConnectCallRefreshDisconnect(t *testing.T) {
	e := newOAuthEnv(t, 3600)
	h, stub := e.h, e.stub

	for name, out := range map[string]string{"/mcp/ossys": e.greetRaw(t), "/mcp": e.greetAggregated(t)} {
		if !strings.Contains(out, `"isError":true`) || !strings.Contains(out, connectionsLink) {
			t.Fatalf("%s before connecting: %s", name, out)
		}
	}
	if stub.Stats().MCPAccepted != 0 {
		t.Fatal("a call without a connection reached the server")
	}

	if resp, body := h.api(t, e.readerTok, http.MethodPost, "/api/v1/servers/ossys/oauth/authorize", nil); resp != http.StatusBadRequest || body["code"] != "session_required" {
		t.Fatalf("authorize with a bearer token = %d %v", resp, body)
	}
	if resp, _ := e.reader.do(t, http.MethodPost, "/api/v1/servers/sample/oauth/authorize", nil); resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusConflict {
		t.Fatalf("authorize on a non-OAuth server = %d", resp.StatusCode)
	}

	cb := e.reader.connect(t, "ossys", e.as)
	if cb.StatusCode != http.StatusFound || cb.Header.Get("Location") != "/connections/ossys?oauth=connected" {
		t.Fatalf("callback = %d %q", cb.StatusCode, cb.Header.Get("Location"))
	}
	authz := stub.AuthorizeRequests()[0]
	if authz.Get("code_challenge_method") != "S256" || authz.Get("code_challenge") == "" || authz.Get("state") == "" ||
		authz.Get("redirect_uri") != oauthRedirect || authz.Get("client_id") != oauthClientID ||
		authz.Get("resource") != e.as.URL+"/mcp" || authz.Get("scope") != "mcp.read" || authz.Get("response_type") != "code" {
		t.Fatalf("authorization request = %v", authz)
	}
	exchange := stub.TokenRequests()[0]
	if exchange.Get("code_verifier") == "" || exchange.Get("resource") != e.as.URL+"/mcp" || exchange.Get("grant_type") != "authorization_code" {
		t.Fatalf("code exchange = %v", exchange)
	}
	if !e.connected(t, e.reader) {
		t.Fatal("not connected after the callback")
	}

	paths := h.vault.Paths()
	if len(paths) != 2 {
		t.Fatalf("vault paths = %v, want the client secret and one user token", paths)
	}
	for _, f := range []string{"/api/v1/servers/ossys", "/api/v1/connections"} {
		_, body := e.reader.do(t, http.MethodGet, f, nil)
		access, refresh := stub.LastTokens()
		if raw, _ := json.Marshal(body); strings.Contains(string(raw), access) || strings.Contains(string(raw), refresh) {
			t.Fatalf("%s leaks a token: %s", f, raw)
		}
	}

	for name, out := range map[string]string{"/mcp/ossys": e.greet(t), "/mcp": e.greetAggregated(t)} {
		if !strings.Contains(out, "hello, hub") {
			t.Fatalf("%s after connecting: %s", name, out)
		}
	}
	first, _ := stub.LastTokens()
	if stub.LastMCPToken() != first {
		t.Fatalf("the server saw %q, want the access token the AS issued", stub.LastMCPToken())
	}

	// Refresh before expiry: the token has 3600 s, the hub refreshes in the last minute.
	h.advance(3500 * time.Second)
	if out := e.greet(t); !strings.Contains(out, "hello, hub") {
		t.Fatalf("call at the edge of expiry: %s", out)
	}
	if got := stub.Stats().RefreshGrants; got != 0 {
		t.Fatalf("refresh grants = %d before the skew, want 0", got)
	}
	h.advance(60 * time.Second)
	if out := e.greet(t); !strings.Contains(out, "hello, hub") {
		t.Fatalf("call after proactive refresh: %s", out)
	}
	second, _ := stub.LastTokens()
	if stub.Stats().RefreshGrants != 1 || second == first || stub.LastMCPToken() != second {
		t.Fatalf("grants = %+v, tokens %q -> %q, server saw %q", stub.Stats(), first, second, stub.LastMCPToken())
	}
	if out := e.greetAggregated(t); !strings.Contains(out, "hello, hub") || stub.Stats().RefreshGrants != 1 {
		t.Fatalf("second call refreshed again: %s %+v", out, stub.Stats())
	}

	// Refresh after a 401: the server drops the token before it expires.
	stub.RevokeAccessTokens()
	h.advance(15 * time.Second)
	rejectedBefore := stub.Stats().MCPRejected
	if out := e.greet(t); !strings.Contains(out, "hello, hub") {
		t.Fatalf("call after a 401 on the relay path: %s", out)
	}
	third, _ := stub.LastTokens()
	if stub.Stats().RefreshGrants != 2 || third == second || stub.Stats().MCPRejected != rejectedBefore+1 {
		t.Fatalf("after the 401: %+v, tokens %q -> %q", stub.Stats(), second, third)
	}
	stub.RevokeAccessTokens()
	h.advance(15 * time.Second)
	if out := e.greetAggregated(t); !strings.Contains(out, "hello, hub") {
		t.Fatalf("call after a 401 on the aggregated path: %s", out)
	}
	if stub.Stats().RefreshGrants != 3 {
		t.Fatalf("refresh grants = %d, want 3", stub.Stats().RefreshGrants)
	}

	// A server that keeps rejecting fresh tokens is not allowed to drive the token endpoint.
	stub.RevokeAccessTokens()
	out := e.greet(t)
	if !strings.Contains(out, "refused your access token") || !strings.Contains(out, connectionsLink) || stub.Stats().RefreshGrants != 3 {
		t.Fatalf("a 401 on a fresh token: %s %+v", out, stub.Stats())
	}

	// Disconnect.
	if resp, _ := e.reader.do(t, http.MethodDelete, "/api/v1/servers/ossys/credential", nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("disconnect = %d", resp.StatusCode)
	}
	if e.connected(t, e.reader) {
		t.Fatal("still connected after disconnect")
	}
	if paths := h.vault.Paths(); len(paths) != 1 || paths[0] != "oauth-client/ossys" {
		t.Fatalf("vault paths after disconnect = %v", paths)
	}
	if out := e.greet(t); !strings.Contains(out, connectionsLink) {
		t.Fatalf("call after disconnect: %s", out)
	}
}

func TestOAuthCallbackIsBoundToTheSession(t *testing.T) {
	e := newOAuthEnv(t, 3600)
	writer := e.h.portalSession(t, "sub-hub-writer", "mcp-ossys-read")

	_, body := e.reader.do(t, http.MethodPost, "/api/v1/servers/ossys/oauth/authorize", nil)
	toAS, err := noRedirect.Get(body["authorizationUrl"].(string))
	if err != nil {
		t.Fatal(err)
	}
	toAS.Body.Close()
	location := toAS.Header.Get("Location")

	if resp := writer.callback(t, location); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback from another session = %d, want 400", resp.StatusCode)
	}
	// The state was spent by the refused attempt, so even the owner is turned away.
	if resp := e.reader.callback(t, location); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback after a refused attempt = %d, want 400", resp.StatusCode)
	}
	if e.stub.Stats().CodeGrants != 0 || len(e.h.vault.Paths()) != 1 {
		t.Fatalf("a refused callback stored something: %+v %v", e.stub.Stats(), e.h.vault.Paths())
	}

	req, _ := http.NewRequest(http.MethodGet, e.h.srv.URL+"/oauth/callback/ossys?state=made-up&code=x", nil)
	req.Header.Set("Cookie", "__Host-mcp_hub_session="+e.reader.cookie)
	if resp, err := noRedirect.Do(req); err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback with an unknown state: %v %v", resp, err)
	}
	req, _ = http.NewRequest(http.MethodGet, e.h.srv.URL+"/oauth/callback/ossys?state=made-up&code=x", nil)
	if resp, err := noRedirect.Do(req); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("callback without a session: %v %v", resp, err)
	}

	// A connected state works once.
	cb := e.reader.connect(t, "ossys", e.as)
	if cb.Header.Get("Location") != "/connections/ossys?oauth=connected" {
		t.Fatalf("callback = %q", cb.Header.Get("Location"))
	}
	if resp := e.reader.callback(t, "https://hub.test"+cb.Request.URL.RequestURI()); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed callback = %d", resp.StatusCode)
	}
}

func TestOAuthDenied(t *testing.T) {
	e := newOAuthEnv(t, 3600)
	e.stub.DenyNextAuthorization()
	cb := e.reader.connect(t, "ossys", e.as)
	if cb.Header.Get("Location") != "/connections/ossys?oauth=denied" {
		t.Fatalf("callback = %q", cb.Header.Get("Location"))
	}
	if e.connected(t, e.reader) {
		t.Fatal("connected after a refusal")
	}
}

func TestOAuthUsersHaveTheirOwnTokens(t *testing.T) {
	e := newOAuthEnv(t, 3600)
	writer := e.h.portalSession(t, "sub-hub-writer", "mcp-ossys-write")
	writerTok := e.h.token(t, "hub-writer", "mcp-ossys-write")
	e.reader.connect(t, "ossys", e.as)
	readerAccess, _ := e.stub.LastTokens()
	writer.connect(t, "ossys", e.as)
	writerAccess, _ := e.stub.LastTokens()
	if readerAccess == writerAccess {
		t.Fatal("two users got the same token")
	}
	if out := e.greet(t); !strings.Contains(out, "hello, hub") || e.stub.LastMCPToken() != readerAccess {
		t.Fatalf("hub-reader: %s, server saw %q", out, e.stub.LastMCPToken())
	}
	out := e.greetAs(t, writerTok)
	if !strings.Contains(out, "hello, hub") || e.stub.LastMCPToken() != writerAccess {
		t.Fatalf("hub-writer: %s, server saw %q", out, e.stub.LastMCPToken())
	}
	if resp, _ := writer.do(t, http.MethodDelete, "/api/v1/servers/ossys/credential", nil); resp.StatusCode != http.StatusNoContent || !e.connected(t, e.reader) {
		t.Fatal("disconnecting one user touched the other")
	}
}

func TestOAuthDeadRefreshTokenMeansNotConnected(t *testing.T) {
	e := newOAuthEnv(t, 600)
	e.reader.connect(t, "ossys", e.as)
	e.stub.RevokeRefreshTokens()
	e.h.advance(11 * time.Minute)
	out := e.greet(t)
	if !strings.Contains(out, "You have not connected your account") || !strings.Contains(out, connectionsLink) {
		t.Fatalf("call with a dead refresh token: %s", out)
	}
	if e.connected(t, e.reader) {
		t.Fatal("the dead connection was kept")
	}
}

func TestOAuthTokenEndpointDownKeepsTheConnection(t *testing.T) {
	e := newOAuthEnv(t, 600)
	e.reader.connect(t, "ossys", e.as)
	e.stub.FailRefresh(true)
	e.h.advance(11 * time.Minute)
	out := e.greet(t)
	if !strings.Contains(out, "could not be renewed") || !strings.Contains(out, connectionsLink) {
		t.Fatalf("call while the token endpoint is down: %s", out)
	}
	if !e.connected(t, e.reader) {
		t.Fatal("a failed refresh removed the connection")
	}
	// Failures are remembered for a few seconds so a down endpoint is not hammered.
	before := len(e.stub.TokenRequests())
	e.greet(t)
	if len(e.stub.TokenRequests()) != before {
		t.Fatal("the token endpoint was asked again straight after a failure")
	}
	e.stub.FailRefresh(false)
	e.h.advance(6 * time.Second)
	if out := e.greet(t); !strings.Contains(out, "hello, hub") {
		t.Fatalf("call after the token endpoint recovered: %s", out)
	}
}

func TestOAuthDiscoveryEndpoint(t *testing.T) {
	e := newOAuthEnv(t, 3600)
	status, body := e.h.api(t, e.adminTok, http.MethodPost, "/api/v1/oauth/discovery", map[string]any{"url": e.as.URL + "/mcp"})
	if status != http.StatusOK || body["authorizationUrl"] != e.as.URL+"/authorize" || body["issuer"] != e.as.URL {
		t.Fatalf("discovery = %d %v", status, body)
	}
	if status, _ := e.h.api(t, e.readerTok, http.MethodPost, "/api/v1/oauth/discovery", map[string]any{"url": e.as.URL + "/mcp"}); status != http.StatusForbidden {
		t.Fatalf("discovery as a user = %d", status)
	}
	status, body = e.h.api(t, e.adminTok, http.MethodPost, "/api/v1/oauth/discovery", map[string]any{"url": e.h.upstream.URL + "/mcp"})
	if status != http.StatusUnprocessableEntity || body["code"] != "discovery_failed" {
		t.Fatalf("discovery of a server that does not ask for auth = %d %v", status, body)
	}
}

func TestOAuthManualEndpointsAndClientChange(t *testing.T) {
	e := newOAuthEnv(t, 3600)
	e.reader.connect(t, "ossys", e.as)
	update := func(client string) (int, map[string]any) {
		return e.h.api(t, e.adminTok, http.MethodPut, "/api/v1/servers/ossys", map[string]any{
			"displayName": "OAuth system", "url": e.as.URL + "/mcp", "credentialKind": "oauth",
			"oauth": map[string]any{
				"authorizationUrl": e.as.URL + "/authorize", "tokenUrl": e.as.URL + "/token", "clientId": client, "clientSecret": oauthClientSecret,
				"scope": "mcp.read", "resource": e.as.URL + "/mcp",
			},
		})
	}
	if status, body := update(oauthClientID); status != http.StatusOK {
		t.Fatalf("update with the same client = %d %v", status, body)
	}
	if !e.connected(t, e.reader) {
		t.Fatal("tokens were deleted although the client did not change")
	}
	if status, body := update("another-client"); status != http.StatusOK {
		t.Fatalf("update with a new client = %d %v", status, body)
	}
	if e.connected(t, e.reader) {
		t.Fatal("tokens of the old client survived a client change")
	}
	if status, body := e.h.api(t, e.adminTok, http.MethodPut, "/api/v1/servers/ossys", map[string]any{
		"displayName": "OAuth system", "url": e.as.URL + "/mcp", "credentialKind": "oauth",
		"oauth": map[string]any{"clientId": "x", "tokenUrl": e.as.URL + "/token"},
	}); status != http.StatusUnprocessableEntity {
		t.Fatalf("one endpoint without the other = %d %v", status, body)
	}
}

func TestOAuthCallbackOfAnotherServerIsRefused(t *testing.T) {
	e := newOAuthEnv(t, 3600)
	_, body := e.reader.do(t, http.MethodPost, "/api/v1/servers/ossys/oauth/authorize", nil)
	toAS, err := noRedirect.Get(body["authorizationUrl"].(string))
	if err != nil {
		t.Fatal(err)
	}
	toAS.Body.Close()
	u, _ := url.Parse(toAS.Header.Get("Location"))
	if u.Path != "/oauth/callback/ossys" {
		t.Fatalf("redirect path = %q, want the per-server one", u.Path)
	}

	other := *u
	other.Path = "/oauth/callback/sample"
	if resp := e.reader.callback(t, other.String()); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback on the redirect URI of another server = %d, want 400", resp.StatusCode)
	}
	if e.stub.Stats().CodeGrants != 0 || e.connected(t, e.reader) {
		t.Fatalf("a response on another server's redirect URI was exchanged: %+v", e.stub.Stats())
	}
	// The refused attempt spent the state.
	if resp := e.reader.callback(t, u.String()); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback after a refused attempt = %d, want 400", resp.StatusCode)
	}

	// The old shared path no longer exists.
	req, _ := http.NewRequest(http.MethodGet, e.h.srv.URL+"/oauth/callback?state=x&code=y", nil)
	req.Header.Set("Cookie", "__Host-mcp_hub_session="+e.reader.cookie)
	if resp, err := noRedirect.Do(req); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("shared callback path: %v %v", resp, err)
	}
}

func TestOAuthIssuerChecks(t *testing.T) {
	advertised := func(c *oauthstub.Config) { c.IssParameter = true }

	t.Run("correct iss connects", func(t *testing.T) {
		e := newOAuthEnv(t, 3600, advertised)
		cb := e.reader.connect(t, "ossys", e.as)
		if cb.Header.Get("Location") != "/connections/ossys?oauth=connected" || !e.connected(t, e.reader) {
			t.Fatalf("callback = %q", cb.Header.Get("Location"))
		}
		if e.stub.Stats().CodeGrants != 1 {
			t.Fatalf("stats = %+v", e.stub.Stats())
		}
	})
	t.Run("wrong iss is refused before the exchange", func(t *testing.T) {
		e := newOAuthEnv(t, 3600, advertised)
		e.stub.SetIssuer("https://other-as.test")
		cb := e.reader.connect(t, "ossys", e.as)
		if cb.Header.Get("Location") != "/connections/ossys?oauth=failed" {
			t.Fatalf("callback = %q", cb.Header.Get("Location"))
		}
		if e.stub.Stats().CodeGrants != 0 || e.connected(t, e.reader) {
			t.Fatalf("a response from another issuer was exchanged: %+v", e.stub.Stats())
		}
	})
	t.Run("missing iss is refused when the server announced it", func(t *testing.T) {
		e := newOAuthEnv(t, 3600, advertised)
		e.stub.OmitIssuer(true)
		cb := e.reader.connect(t, "ossys", e.as)
		if cb.Header.Get("Location") != "/connections/ossys?oauth=failed" || e.stub.Stats().CodeGrants != 0 {
			t.Fatalf("callback = %q, %+v", cb.Header.Get("Location"), e.stub.Stats())
		}
	})
	t.Run("wrong iss on an error response is refused too", func(t *testing.T) {
		e := newOAuthEnv(t, 3600, advertised)
		e.stub.SetIssuer("https://other-as.test")
		e.stub.DenyNextAuthorization()
		cb := e.reader.connect(t, "ossys", e.as)
		if cb.Header.Get("Location") != "/connections/ossys?oauth=failed" {
			t.Fatalf("callback = %q", cb.Header.Get("Location"))
		}
	})
	t.Run("no iss is accepted when nothing was announced", func(t *testing.T) {
		e := newOAuthEnv(t, 3600)
		cb := e.reader.connect(t, "ossys", e.as)
		if cb.Header.Get("Location") != "/connections/ossys?oauth=connected" {
			t.Fatalf("callback = %q", cb.Header.Get("Location"))
		}
	})
	t.Run("a stored issuer is compared even when not announced", func(t *testing.T) {
		e := newOAuthEnv(t, 3600)
		e.stub.SetIssuer("https://other-as.test")
		cb := e.reader.connect(t, "ossys", e.as)
		if cb.Header.Get("Location") != "/connections/ossys?oauth=failed" || e.stub.Stats().CodeGrants != 0 {
			t.Fatalf("callback = %q, %+v", cb.Header.Get("Location"), e.stub.Stats())
		}
	})
	t.Run("the issuer can be edited", func(t *testing.T) {
		e := newOAuthEnv(t, 3600)
		e.stub.SetIssuer("https://as.example.invalid")
		status, body := e.h.api(t, e.adminTok, http.MethodPut, "/api/v1/servers/ossys", map[string]any{
			"displayName": "OAuth system", "url": e.as.URL + "/mcp", "credentialKind": "oauth",
			"oauth": map[string]any{
				"authorizationUrl": e.as.URL + "/authorize", "tokenUrl": e.as.URL + "/token", "clientId": oauthClientID,
				"issuer": "https://as.example.invalid", "scope": "mcp.read", "resource": e.as.URL + "/mcp",
			},
		})
		if status != http.StatusOK || body["oauth"].(map[string]any)["issuer"] != "https://as.example.invalid" {
			t.Fatalf("update = %d %v", status, body)
		}
		if cb := e.reader.connect(t, "ossys", e.as); cb.Header.Get("Location") != "/connections/ossys?oauth=connected" {
			t.Fatalf("callback = %q", cb.Header.Get("Location"))
		}
	})
	t.Run("an issuer with a query is rejected", func(t *testing.T) {
		e := newOAuthEnv(t, 3600)
		status, _ := e.h.api(t, e.adminTok, http.MethodPut, "/api/v1/servers/ossys", map[string]any{
			"displayName": "OAuth system", "url": e.as.URL + "/mcp", "credentialKind": "oauth",
			"oauth": map[string]any{"tokenUrl": e.as.URL + "/token", "authorizationUrl": e.as.URL + "/authorize", "clientId": oauthClientID, "issuer": e.as.URL + "/?x=1"},
		})
		if status != http.StatusUnprocessableEntity {
			t.Fatalf("update with a bad issuer = %d", status)
		}
	})
}

func TestOAuthServerEditedWithoutDeletionLosesTheConnection(t *testing.T) {
	e := newOAuthEnv(t, 3600)
	e.reader.connect(t, "ossys", e.as)
	if !e.connected(t, e.reader) {
		t.Fatal("not connected")
	}
	// An edit that bypasses the handler, as a race with it would: the stored
	// binding alone must stop the token from being used.
	srv, err := e.h.st.GetServer(t.Context(), "ossys")
	if err != nil {
		t.Fatal(err)
	}
	srv.URL = "https://elsewhere.test/mcp"
	if _, err := e.h.st.UpdateServer(t.Context(), srv, store.AdminEntry{}); err != nil {
		t.Fatal(err)
	}
	if e.connected(t, e.reader) {
		t.Fatal("still connected after the origin changed under the token")
	}
	if paths := e.h.vault.Paths(); len(paths) != 1 || paths[0] != "oauth-client/ossys" {
		t.Fatalf("vault paths = %v, want only the client secret", paths)
	}
}
