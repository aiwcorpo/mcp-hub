package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aiwcorpo/mcp-hub/e2e/probe"
	"github.com/aiwcorpo/mcp-hub/e2e/sample"
	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/calllog"
	"github.com/aiwcorpo/mcp-hub/internal/config"
	"github.com/aiwcorpo/mcp-hub/internal/idptest"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
	"github.com/aiwcorpo/mcp-hub/internal/vault"
	"github.com/aiwcorpo/mcp-hub/internal/web"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

const audience = "mcp-hub"

type hub struct {
	srv      *httptest.Server
	app      *web.Server
	st       *memory.Store
	vault    *vault.Memory
	idp      *idptest.Provider
	upstream *httptest.Server

	mu           sync.Mutex
	upstreamSeen []http.Header
	// skew moves the clock of the app forward, to reach token expiry without waiting.
	skew atomic.Int64
}

func (h *hub) advance(d time.Duration) { h.skew.Add(int64(d)) }

func (h *hub) token(t *testing.T, user string, groups ...string) string {
	return h.idp.AccessToken(t, audience, "sub-"+user, user, groups)
}

func (h *hub) seen() []http.Header {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]http.Header(nil), h.upstreamSeen...)
}

// newHub starts the app in front of the given upstream handler with the
// "sample" server registered (PAT credentials, plain http allowed).
func newHub(t *testing.T, upstream http.Handler, withIdP bool) *hub {
	t.Helper()
	return newHubWithGuard(t, upstream, withIdP, loopbackGuard(t))
}

// newHubWithGuard is newHub with the given outbound address policy.
func newHubWithGuard(t *testing.T, upstream http.Handler, withIdP bool, guard *netguard.Policy) *hub {
	t.Helper()
	h := &hub{st: memory.New(), vault: vault.NewMemory()}
	h.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.upstreamSeen = append(h.upstreamSeen, r.Header.Clone())
		h.mu.Unlock()
		upstream.ServeHTTP(w, r)
	}))
	t.Cleanup(h.upstream.Close)

	cfg := &config.Config{PublicURL: "https://hub.test", AllowPlainHTTPUpstream: true}
	cfg.OIDC = config.OIDC{ClientID: "portal", ClientSecret: "s", Audience: audience, GroupsClaim: "groups", GroupPrefix: "mcp-"}
	var idp *access.IdP
	if withIdP {
		h.idp = idptest.New(t)
		cfg.OIDC.Issuer = h.idp.Issuer
		idp = access.NewIdP(cfg.OIDC, cfg.PublicURL)
	}
	h.app = web.New(web.Deps{
		Config: cfg, Logger: quiet, Store: h.st, Vault: h.vault, IdP: idp, Guard: guard,
		Calls: &calllog.Recorder{Store: h.st, Log: quiet},
		Now:   func() time.Time { return time.Now().Add(time.Duration(h.skew.Load())) },
	})
	h.srv = httptest.NewServer(h.app)
	t.Cleanup(h.srv.Close)

	if _, err := h.st.CreateServer(context.Background(), store.Server{
		ID: "sample", DisplayName: "Sample", URL: h.upstream.URL + "/mcp", CredentialKind: store.KindPAT, CreatedBy: "test",
	}, store.AdminEntry{Action: "server.create", TargetType: "server", TargetID: "sample"}); err != nil {
		t.Fatal(err)
	}
	return h
}

// loopbackGuard allows the httptest servers, which listen on loopback.
func loopbackGuard(t *testing.T) *netguard.Policy {
	t.Helper()
	g, err := netguard.New(netguard.Options{Allow: []string{"127.0.0.0/8", "::1/128"}})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func sampleUpstream() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/mcp", sample.Handler())
	return mux
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

func (h *hub) client(token string) *http.Client {
	return &http.Client{Transport: bearer{token: token, next: http.DefaultTransport}}
}

func (h *hub) putPAT(t *testing.T, token, pat string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"token": pat})
	req, _ := http.NewRequest(http.MethodPut, h.srv.URL+"/api/v1/servers/sample/credential", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("store PAT = %d", resp.StatusCode)
	}
}

// seedSampleTools stores the classes the sample server's annotations give, as
// if a user had listed its tools through the hub.
func (h *hub) seedSampleTools(t *testing.T) { h.seedToolsFor(t, "sample") }

// seedToolsFor does the same for another server that runs the sample tools.
func (h *hub) seedToolsFor(t *testing.T, serverID string) {
	t.Helper()
	cat := &access.Catalog{Store: h.st}
	_, err := cat.Sync(context.Background(), serverID, []store.ToolSeen{
		{Name: "greet", Annotations: json.RawMessage(`{"readOnlyHint":true}`)},
		{Name: "countdown", Annotations: json.RawMessage(`{"readOnlyHint":false,"destructiveHint":false}`)},
		{Name: "wipe"},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func rpc(t *testing.T, h *hub, token, path, body string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

func TestTokenFromIdPReachesServerWithUsersPAT(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	reader := h.token(t, "hub-reader", "mcp-sample-write")
	h.putPAT(t, reader, "pat-of-hub-reader")

	const steps = 5
	const delay = 100 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := probe.Run(ctx, h.srv.URL+"/mcp/sample", h.client(reader), steps, delay)
	if err != nil {
		t.Fatal(err)
	}
	if res.GreetResult != "hello, hub" || res.FinalSteps != steps {
		t.Fatalf("greet = %q, steps = %d", res.GreetResult, res.FinalSteps)
	}
	if err := res.Streamed(steps, delay); err != nil {
		t.Error(err)
	}

	seen := h.seen()
	if len(seen) == 0 {
		t.Fatal("upstream saw nothing")
	}
	for _, hd := range seen {
		if got := hd.Get("Authorization"); got != "Bearer pat-of-hub-reader" {
			t.Fatalf("upstream Authorization = %q, want the PAT of the user", got)
		}
	}

	// The countdown entry is written when the relay handler returns, which can
	// be just after the client has read the last event of the stream.
	var calls []store.Call
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		calls, _ = h.st.ListCalls(context.Background(), store.CallFilter{})
		if len(calls) >= 2 || time.Now().After(deadline) {
			break
		}
	}
	if len(calls) != 2 {
		t.Fatalf("call log has %d entries, want greet and countdown: %+v", len(calls), calls)
	}
	byTool := map[string]store.Call{}
	for _, c := range calls {
		byTool[c.Tool] = c
	}
	g, ok := byTool["greet"]
	if !ok || g.UserSub != "sub-hub-reader" || g.UserName != "hub-reader" || g.ServerID != "sample" || g.Status != "ok" || len(g.ArgsSHA256) != 64 || g.RequestID == "" {
		t.Fatalf("greet entry = %+v", g)
	}
	if _, ok := byTool["countdown"]; !ok {
		t.Fatal("countdown not logged")
	}
}

func TestMissingOrInvalidTokenGets401WithMetadataPointer(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	for name, tok := range map[string]string{"none": "", "garbage": "not-a-jwt"} {
		resp, _ := rpc(t, h, tok, "/mcp/sample", `{}`)
		if resp.StatusCode != 401 {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
		wa := resp.Header.Get("WWW-Authenticate")
		if !strings.Contains(wa, `resource_metadata="https://hub.test/.well-known/oauth-protected-resource"`) {
			t.Errorf("%s: WWW-Authenticate = %q", name, wa)
		}
		if tok != "" && !strings.Contains(wa, "invalid_token") {
			t.Errorf("%s: WWW-Authenticate lacks invalid_token: %q", name, wa)
		}
	}
	if len(h.seen()) != 0 {
		t.Fatal("an unauthenticated request reached the upstream")
	}

	wrongAud := h.idp.AccessToken(t, "some-other-api", "sub-x", "x", []string{"mcp-sample-read"})
	if resp, _ := rpc(t, h, wrongAud, "/mcp/sample", `{}`); resp.StatusCode != 401 {
		t.Errorf("token for another audience = %d", resp.StatusCode)
	}
}

func TestServerWithoutGroupIsInvisible(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	writer := h.token(t, "hub-writer", "mcp-other-read", "finance")
	for _, path := range []string{"/mcp/sample", "/mcp/unknown"} {
		resp, _ := rpc(t, h, writer, path, `{}`)
		if resp.StatusCode != 404 {
			t.Errorf("%s: status %d, want 404", path, resp.StatusCode)
		}
	}
	admin := h.token(t, "hub-admin", "mcp-admin")
	if resp, _ := rpc(t, h, admin, "/mcp/sample", `{}`); resp.StatusCode != 404 {
		t.Errorf("an administrator without a server group reached the server: %d", resp.StatusCode)
	}
	if len(h.seen()) != 0 {
		t.Fatal("a request without access reached the upstream")
	}
}

func TestUserWithoutCredentialGetsToolErrorWithPortalLink(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	h.seedSampleTools(t)
	reader := h.token(t, "hub-reader", "mcp-sample-read")

	_, body := rpc(t, h, reader, "/mcp/sample", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"greet","arguments":{"name":"x"}}}`)
	var out struct {
		ID     int `json:"id"`
		Result struct {
			IsError bool `json:"isError"`
			Content []struct{ Text string }
		}
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("not JSON: %s", body)
	}
	if out.ID != 7 || !out.Result.IsError || len(out.Result.Content) != 1 || !strings.Contains(out.Result.Content[0].Text, "https://hub.test/connections/sample") {
		t.Fatalf("response = %s", body)
	}

	_, body = rpc(t, h, reader, "/mcp/sample", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if !strings.Contains(body, `"error"`) || !strings.Contains(body, "-32001") {
		t.Fatalf("initialize without credential = %s", body)
	}
	resp, _ := rpc(t, h, reader, "/mcp/sample", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if resp.StatusCode != 202 {
		t.Fatalf("notification without credential = %d", resp.StatusCode)
	}
	if len(h.seen()) != 0 {
		t.Fatal("the upstream was called without a credential")
	}
	calls, _ := h.st.ListCalls(context.Background(), store.CallFilter{})
	if len(calls) != 1 || calls[0].Status != "not_connected" {
		t.Fatalf("call log = %+v", calls)
	}
}

func TestNoIdPRefusesEveryMCPRequest(t *testing.T) {
	h := newHub(t, sampleUpstream(), false)
	for _, p := range []string{"/mcp", "/mcp/sample"} {
		resp, _ := rpc(t, h, "anything", p, `{}`)
		if resp.StatusCode != 503 {
			t.Errorf("%s without IdP = %d, want 503", p, resp.StatusCode)
		}
	}
	resp, err := http.Get(h.srv.URL + "/.well-known/oauth-protected-resource")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("metadata without IdP = %d", resp.StatusCode)
	}
}

func TestProtectedResourceMetadata(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	for path, resource := range map[string]string{
		"/.well-known/oauth-protected-resource":            "https://hub.test/mcp",
		"/.well-known/oauth-protected-resource/mcp":        "https://hub.test/mcp",
		"/.well-known/oauth-protected-resource/mcp/sample": "https://hub.test/mcp/sample",
	} {
		resp, err := http.Get(h.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Resource string   `json:"resource"`
			AuthSrv  []string `json:"authorization_servers"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&doc)
		resp.Body.Close()
		if doc.Resource != resource || len(doc.AuthSrv) != 1 || doc.AuthSrv[0] != h.idp.Issuer {
			t.Errorf("%s = %+v", path, doc)
		}
	}
}

func TestRelayDropsClientCredentialsAndCookies(t *testing.T) {
	var got http.Header
	h := newHub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "x"})
		w.WriteHeader(http.StatusAccepted)
	}), true)
	reader := h.token(t, "hub-reader", "mcp-sample-read")
	h.putPAT(t, reader, "pat-1")

	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/mcp/sample", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+reader)
	req.Header.Set("Cookie", "a=b")
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	req.Header.Set("Mcp-Session-Id", "s1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	for _, name := range []string{"Cookie", "X-Forwarded-For", "X-Forwarded-Host"} {
		if v := got.Get(name); v != "" {
			t.Errorf("%s reached the upstream: %q", name, v)
		}
	}
	if got.Get("Authorization") != "Bearer pat-1" {
		t.Errorf("upstream Authorization = %q", got.Get("Authorization"))
	}
	if strings.Contains(got.Get("Authorization"), reader) {
		t.Error("the token of the AI client was forwarded")
	}
	if got.Get("Mcp-Session-Id") != "s1" || got.Get("X-Request-Id") == "" {
		t.Errorf("session or request id header missing: %v", got)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Error("Set-Cookie from the upstream reached the client")
	}
}

func TestRelayBodyLimitsAndBatches(t *testing.T) {
	h := newHub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}), true)
	reader := h.token(t, "hub-reader", "mcp-sample-read")
	h.putPAT(t, reader, "pat-1")

	big := strings.Repeat("a", 5<<20)
	for name, body := range map[string]io.Reader{
		"known length": strings.NewReader(big),
		"chunked":      io.NopCloser(strings.NewReader(big)),
	} {
		req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/mcp/sample", body)
		req.Header.Set("Authorization", "Bearer "+reader)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: status %d, want 413", name, resp.StatusCode)
		}
	}
	if resp, _ := rpc(t, h, reader, "/mcp/sample", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`); resp.StatusCode != 400 {
		t.Errorf("batch = %d, want 400", resp.StatusCode)
	}
}

func TestRelayForwardsGetAndDelete(t *testing.T) {
	var mu sync.Mutex
	var bodyBytes int64
	methods := map[string]int{}
	h := newHub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		mu.Lock()
		methods[r.Method]++
		bodyBytes += n
		mu.Unlock()
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "id: 1\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n")
			return
		}
		w.WriteHeader(http.StatusOK)
	}), true)
	reader := h.token(t, "hub-reader", "mcp-sample-read")
	h.putPAT(t, reader, "pat-1")

	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		req, _ := http.NewRequest(method, h.srv.URL+"/mcp/sample", io.NopCloser(strings.NewReader(strings.Repeat("a", 1024))))
		req.Header.Set("Authorization", "Bearer "+reader)
		req.Header.Set("Last-Event-Id", "0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d, want 200", method, resp.StatusCode)
		}
		if method == http.MethodGet && !strings.Contains(string(raw), "notifications/message") {
			t.Errorf("GET body = %q, want the event stream", raw)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if methods[http.MethodGet] != 1 || methods[http.MethodDelete] != 1 {
		t.Fatalf("upstream saw %v, want one GET and one DELETE", methods)
	}
	if bodyBytes != 0 {
		t.Fatalf("upstream received %d body bytes on GET and DELETE, want 0", bodyBytes)
	}
}

func TestRelayUnavailableUpstream(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	h.upstream.Close()
	reader := h.token(t, "hub-reader", "mcp-sample-read")
	h.putPAT(t, reader, "pat-1")
	resp, _ := rpc(t, h, reader, "/mcp/sample", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
}

func TestRoutes(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	reader := h.token(t, "hub-reader", "mcp-sample-read")

	cases := []struct {
		method, path, token string
		want                int
	}{
		{"GET", "/healthz", "", 200},
		{"GET", "/readyz", "", 200},
		{"GET", "/", "", 200},
		{"GET", "/nothing.js", "", 404},
		{"POST", "/nothing", "", 404},
		{"GET", "/mcp", "", 401},
		{"POST", "/mcp", reader, 400},
		{"GET", "/mcp", reader, 405},
		{"PUT", "/mcp/sample", reader, 405},
		{"GET", "/api/v1/session", "", 200},
		{"GET", "/api/v1/servers", "", 401},
	}
	for _, c := range cases {
		req, _ := http.NewRequest(c.method, h.srv.URL+c.path, nil)
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s = %d, want %d", c.method, c.path, resp.StatusCode, c.want)
		}
	}

	h.app.SetDraining()
	resp, err := http.Get(h.srv.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("readyz while draining = %d", resp.StatusCode)
	}
}

func TestDrainingEndsEventStreamsButNotCalls(t *testing.T) {
	callReached, release := make(chan struct{}), make(chan struct{})
	h := newHub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			return
		}
		close(callReached)
		select {
		case <-release:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
		case <-r.Context().Done():
		}
	}), true)
	h.seedSampleTools(t)
	reader := h.token(t, "hub-reader", "mcp-sample-read")
	h.putPAT(t, reader, "pat-1")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, h.srv.URL+"/mcp/sample", nil)
	stream, err := h.client(reader).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	answer := make(chan string, 1)
	go func() {
		_, body := rpc(t, h, reader, "/mcp/sample", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"greet"}}`)
		answer <- body
	}()
	<-callReached

	h.app.SetDraining()
	_, _ = io.Copy(io.Discard, stream.Body)
	if ctx.Err() != nil {
		t.Error("the event stream stayed open, it would hold up the shutdown")
	}
	close(release)
	if body := <-answer; !strings.Contains(body, `"result"`) {
		t.Errorf("answer of the running call = %q", body)
	}
}
