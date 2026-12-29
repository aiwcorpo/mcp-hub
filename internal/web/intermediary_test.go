package web_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/aiwcorpo/mcp-hub/e2e/intermediary"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
)

const (
	stubClientID = "hub"
	stubSecret   = "stub-client-secret"
)

// kong is an intermediary stub in front of the hub's test upstream, which
// only accepts personal access tokens.
type kong struct {
	stub *intermediary.Stub
	srv  *httptest.Server

	mu   sync.Mutex
	seen []http.Header
}

func (k *kong) headers() []http.Header {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]http.Header(nil), k.seen...)
}

func requirePAT(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer pat-") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func newKong(t *testing.T, h *hub) *kong {
	t.Helper()
	backend, _ := url.Parse(h.upstream.URL + "/mcp")
	k := &kong{stub: intermediary.New(intermediary.Config{ClientID: stubClientID, ClientSecret: stubSecret, Backend: backend})}
	k.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			k.mu.Lock()
			k.seen = append(k.seen, r.Header.Clone())
			k.mu.Unlock()
		}
		k.stub.ServeHTTP(w, r)
	}))
	t.Cleanup(k.srv.Close)
	return k
}

func (k *kong) serverBody(secret string) map[string]any {
	return map[string]any{
		"id": "kong", "displayName": "Behind Kong", "url": k.srv.URL + "/mcp", "credentialKind": "pat",
		"intermediary": map[string]any{
			"tokenUrl": k.srv.URL + "/oauth/token", "clientId": stubClientID, "clientSecret": secret, "scope": "mcp", "audience": "backend",
		},
	}
}

func (h *hub) putPATFor(t *testing.T, token, serverID, pat string) {
	t.Helper()
	if status, body := h.api(t, token, http.MethodPut, "/api/v1/servers/"+serverID+"/credential", map[string]string{"token": pat}); status != http.StatusOK {
		t.Fatalf("store PAT for %s = %d %v", serverID, status, body)
	}
}

func rawCall(t *testing.T, h *hub, token, path string, headers map[string]string, body string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

func aggregatedGreet(t *testing.T, h *hub, token string) string {
	t.Helper()
	_, out := rawCall(t, h, token, "/mcp", nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kong__greet","arguments":{"name":"hub"}}}`)
	return out
}

func TestIntermediaryWithPATReachesTheServer(t *testing.T) {
	up := requirePAT(sampleUpstream())
	h := newHub(t, up, true)
	k := newKong(t, h)
	admin := h.token(t, "hub-admin", "mcp-admin")
	reader := h.token(t, "hub-reader", "mcp-kong-write")

	status, created := h.api(t, admin, http.MethodPost, "/api/v1/servers", k.serverBody(stubSecret))
	if status != http.StatusCreated {
		t.Fatalf("create = %d %v", status, created)
	}
	if raw, _ := json.Marshal(created); strings.Contains(string(raw), stubSecret) {
		t.Fatal("the client secret came back in the response")
	}
	if inter, _ := created["intermediary"].(map[string]any); inter["clientId"] != stubClientID || inter["tokenUrl"] != k.srv.URL+"/oauth/token" {
		t.Errorf("intermediary in response = %v", created["intermediary"])
	}
	paths := h.vault.Paths()
	if len(paths) != 1 || paths[0] != "intermediary/kong" {
		t.Fatalf("vault paths = %v", paths)
	}
	if status, _ := h.api(t, reader, http.MethodGet, "/api/v1/servers/kong", nil); status != http.StatusOK {
		t.Fatalf("hub-reader cannot see the server: %d", status)
	}
	if status, got := h.api(t, reader, http.MethodGet, "/api/v1/servers/kong", nil); status != 200 || got["intermediary"] != nil {
		t.Errorf("a user sees the intermediary configuration: %v", got["intermediary"])
	}
	h.putPATFor(t, reader, "kong", "pat-of-hub-reader")

	s := h.session(t, reader, "/mcp/kong", nil)
	if res, err := s.ListTools(context.Background(), nil); err != nil || len(res.Tools) != 2 {
		t.Fatalf("tools/list = %v, %v", res, err)
	}
	for range 3 {
		if text, isErr := callText(t, s, "greet", map[string]any{"name": "hub"}); isErr || !strings.Contains(text, "hello, hub") {
			t.Fatalf("greet = %q, error %v", text, isErr)
		}
	}
	if out := aggregatedGreet(t, h, reader); !strings.Contains(out, "hello, hub") && !strings.Contains(out, "has not been listed") {
		t.Fatalf("aggregated call: %s", out)
	}

	seen := k.headers()
	if len(seen) == 0 {
		t.Fatal("the intermediary saw nothing")
	}
	for _, hd := range seen {
		auth := hd.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer stub-") || hd.Get("X-Mcp-Credential") != "pat-of-hub-reader" || hd.Get("X-Mcp-Credential-Type") != "user-secret" {
			t.Fatalf("headers at the intermediary: Authorization=%q X-MCP-Credential=%q type=%q", auth, hd.Get("X-Mcp-Credential"), hd.Get("X-Mcp-Credential-Type"))
		}
		if hd.Get("Cookie") != "" || hd.Get("X-Forwarded-For") != "" {
			t.Errorf("forbidden headers reached the intermediary: %v", hd)
		}
	}
	for _, hd := range h.seen() {
		if hd.Get("Authorization") != "Bearer pat-of-hub-reader" || hd.Get("X-Mcp-Credential") != "" {
			t.Fatalf("backend headers: %v", hd)
		}
	}
	if issued := k.stub.Stats().TokensIssued; issued != 1 {
		t.Errorf("tokens issued = %d, want one for the whole run (cache and single flight)", issued)
	}
}

func TestClientCannotInjectCredentialHeaders(t *testing.T) {
	h := newHub(t, requirePAT(sampleUpstream()), true)
	k := newKong(t, h)
	admin := h.token(t, "hub-admin", "mcp-admin")
	reader := h.token(t, "hub-reader", "mcp-kong-write")
	if status, body := h.api(t, admin, http.MethodPost, "/api/v1/servers", k.serverBody(stubSecret)); status != http.StatusCreated {
		t.Fatalf("create = %d %v", status, body)
	}
	h.putPATFor(t, reader, "kong", "pat-of-hub-reader")

	resp, _ := rawCall(t, h, reader, "/mcp/kong", map[string]string{
		"X-MCP-Credential": "pat-evil", "X-MCP-Credential-Type": "user-oauth", "Cookie": "a=b",
	}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize = %d", resp.StatusCode)
	}
	seen := k.headers()
	if len(seen) != 1 || seen[0].Get("X-Mcp-Credential") != "pat-of-hub-reader" || seen[0].Get("X-Mcp-Credential-Type") != "user-secret" || seen[0].Get("Cookie") != "" {
		t.Fatalf("headers at the intermediary: %v", seen)
	}
}

func TestIntermediaryTokenIsDroppedOn401AndFetchedAgain(t *testing.T) {
	h := newHub(t, requirePAT(sampleUpstream()), true)
	k := newKong(t, h)
	admin := h.token(t, "hub-admin", "mcp-admin")
	reader := h.token(t, "hub-reader", "mcp-kong-write")
	if status, body := h.api(t, admin, http.MethodPost, "/api/v1/servers", k.serverBody(stubSecret)); status != http.StatusCreated {
		t.Fatalf("create = %d %v", status, body)
	}
	h.putPATFor(t, reader, "kong", "pat-of-hub-reader")
	h.seedToolsFor(t, "kong")

	if out := aggregatedGreet(t, h, reader); !strings.Contains(out, "hello, hub") {
		t.Fatalf("first call: %s", out)
	}
	if out := aggregatedGreet(t, h, reader); !strings.Contains(out, "hello, hub") || k.stub.Stats().TokensIssued != 1 {
		t.Fatalf("second call: %s, tokens issued %d", out, k.stub.Stats().TokensIssued)
	}

	// The token is young, so repeated 401s must not turn into a token
	// request each: one user's refused call would otherwise flood the endpoint.
	k.stub.Revoke()
	for range 3 {
		if out := aggregatedGreet(t, h, reader); !strings.Contains(out, "refused your credentials") {
			t.Fatalf("call with a revoked token: %s", out)
		}
	}
	if issued := k.stub.Stats().TokensIssued; issued != 1 {
		t.Errorf("tokens issued = %d, want 1", issued)
	}
}

func TestConnectionTestShowsEveryStep(t *testing.T) {
	h := newHub(t, requirePAT(sampleUpstream()), true)
	k := newKong(t, h)
	admin := h.token(t, "hub-admin", "mcp-admin")
	reader := h.token(t, "hub-reader", "mcp-kong-write")
	if status, body := h.api(t, admin, http.MethodPost, "/api/v1/servers", k.serverBody(stubSecret)); status != http.StatusCreated {
		t.Fatalf("create = %d %v", status, body)
	}

	if status, _ := h.api(t, reader, http.MethodPost, "/api/v1/servers/kong/test", nil); status != http.StatusForbidden {
		t.Errorf("a user ran the test: %d", status)
	}
	if status, _ := h.api(t, admin, http.MethodPost, "/api/v1/servers/ghost/test", nil); status != http.StatusNotFound {
		t.Errorf("unknown server: %d", status)
	}

	stepsOf := func(res map[string]any) map[string]string {
		out := map[string]string{}
		for _, s := range res["steps"].([]any) {
			m := s.(map[string]any)
			out[m["name"].(string)] = m["status"].(string)
		}
		return out
	}

	// The test connects as the administrator, who has stored nothing yet.
	_, res := h.api(t, admin, http.MethodPost, "/api/v1/servers/kong/test", nil)
	st := stepsOf(res)
	if res["ok"] != false || st["dns"] != "ok" || st["tls"] != "skipped" || st["intermediary_token"] != "ok" || st["initialize"] != "failed" || st["tools_list"] != "skipped" {
		t.Fatalf("without a token: %v", res)
	}
	if f, _ := res["failure"].(string); !strings.HasPrefix(f, "initialize: ") || !strings.Contains(f, "your own token") {
		t.Errorf("failure = %q", f)
	}

	h.putPATFor(t, admin, "kong", "pat-of-hub-admin")
	_, res = h.api(t, admin, http.MethodPost, "/api/v1/servers/kong/test", nil)
	st = stepsOf(res)
	if res["ok"] != true || res["failure"] != "" || st["initialize"] != "ok" || st["tools_list"] != "ok" || res["toolCount"] != float64(3) {
		t.Fatalf("with a token: %v", res)
	}
	if k.stub.Stats().TokensIssued != 2 {
		t.Errorf("the test must fetch a fresh token each time, issued = %d", k.stub.Stats().TokensIssued)
	}
	// No user has listed the tools through /mcp yet; the test alone puts them
	// in front of the administrator with their proposed classes.
	_, tools := h.api(t, admin, http.MethodGet, "/api/v1/servers/kong/tools", nil)
	classes := map[string]any{}
	for _, it := range tools["items"].([]any) {
		m := it.(map[string]any)
		classes[m["name"].(string)] = m["class"]
	}
	if len(classes) != 3 || classes["greet"] != "read" || classes["countdown"] != "write" || classes["wipe"] != "destructive" {
		t.Errorf("tools after the test: %v", classes)
	}

	// A wrong PAT: the intermediary lets the request through and the backend refuses.
	h.putPATFor(t, admin, "kong", "wrong")
	_, res = h.api(t, admin, http.MethodPost, "/api/v1/servers/kong/test", nil)
	if f, _ := res["failure"].(string); res["ok"] != false || !strings.HasPrefix(f, "initialize: ") || !strings.Contains(f, "401") {
		t.Errorf("wrong PAT: %v", res)
	}

	// A wrong client secret fails at the token step and says so.
	body := k.serverBody("")
	body["intermediary"].(map[string]any)["clientSecret"] = "wrong-secret"
	if status, b := h.api(t, admin, http.MethodPut, "/api/v1/servers/kong", body); status != http.StatusOK {
		t.Fatalf("update = %d %v", status, b)
	}
	_, res = h.api(t, admin, http.MethodPost, "/api/v1/servers/kong/test", nil)
	st = stepsOf(res)
	f, _ := res["failure"].(string)
	if st["dns"] != "ok" || st["intermediary_token"] != "failed" || st["initialize"] != "skipped" || st["tools_list"] != "skipped" ||
		!strings.HasPrefix(f, "intermediary_token: ") || !strings.Contains(f, "client secret") || strings.Contains(f, "wrong-secret") {
		t.Errorf("wrong client secret: %v", res)
	}
}

func TestIntermediaryEditing(t *testing.T) {
	h := newHub(t, requirePAT(sampleUpstream()), true)
	k := newKong(t, h)
	admin := h.token(t, "hub-admin", "mcp-admin")
	if status, body := h.api(t, admin, http.MethodPost, "/api/v1/servers", k.serverBody(stubSecret)); status != http.StatusCreated {
		t.Fatalf("create = %d %v", status, body)
	}

	body := k.serverBody("")
	if status, b := h.api(t, admin, http.MethodPut, "/api/v1/servers/kong", body); status != http.StatusOK {
		t.Fatalf("update without a secret, same endpoint = %d %v", status, b)
	}
	body["intermediary"].(map[string]any)["tokenUrl"] = k.srv.URL + "/other/token"
	if status, b := h.api(t, admin, http.MethodPut, "/api/v1/servers/kong", body); status != http.StatusUnprocessableEntity || b["code"] != "invalid_intermediary" {
		t.Errorf("new token URL without a secret = %d %v", status, b)
	}

	moved := k.serverBody("")
	moved["url"] = strings.Replace(k.srv.URL, "127.0.0.1", "localhost", 1) + "/mcp"
	if status, b := h.api(t, admin, http.MethodPut, "/api/v1/servers/kong", moved); status != http.StatusUnprocessableEntity || b["code"] != "invalid_intermediary" {
		t.Errorf("new server origin without a secret = %d %v", status, b)
	}

	// Without an intermediary a server needs a credential kind that works alone.
	none := map[string]any{"id": "bare", "displayName": "Bare", "url": k.srv.URL + "/mcp", "credentialKind": "none"}
	if status, _ := h.api(t, admin, http.MethodPost, "/api/v1/servers", none); status != http.StatusCreated {
		t.Fatalf("plain http test mode allows none: %d", status)
	}
	for _, bad := range []map[string]any{
		{"tokenUrl": "ftp://x.test/t", "clientId": "a", "clientSecret": "b"},
		{"tokenUrl": k.srv.URL + "/t", "clientId": "", "clientSecret": "b"},
		{"tokenUrl": k.srv.URL + "/t", "clientId": "a", "clientSecret": ""},
		{"tokenUrl": "http://user:pw@x.test/t", "clientId": "a", "clientSecret": "b"},
	} {
		b := k.serverBody("x")
		b["id"], b["intermediary"] = "other", bad
		if status, _ := h.api(t, admin, http.MethodPost, "/api/v1/servers", b); status != http.StatusUnprocessableEntity {
			t.Errorf("intermediary %v accepted: %d", bad, status)
		}
	}

	if status, b := h.api(t, admin, http.MethodPut, "/api/v1/servers/kong", map[string]any{
		"displayName": "Behind Kong", "url": k.srv.URL + "/mcp", "credentialKind": "pat",
	}); status != http.StatusOK || b["intermediary"] != nil {
		t.Fatalf("removing the intermediary = %d %v", status, b)
	}
	if paths := h.vault.Paths(); len(paths) != 0 {
		t.Errorf("the client secret stayed in the vault: %v", paths)
	}

	if status, _ := h.api(t, admin, http.MethodPost, "/api/v1/servers", k.serverBody(stubSecret)); status != http.StatusConflict {
		t.Errorf("duplicate id = %d", status)
	}
	if status, _ := h.api(t, admin, http.MethodPut, "/api/v1/servers/kong", k.serverBody(stubSecret)); status != http.StatusOK {
		t.Fatal("re-adding the intermediary failed")
	}
	if status, _ := h.api(t, admin, http.MethodDelete, "/api/v1/servers/kong", nil); status != http.StatusNoContent {
		t.Fatal("delete failed")
	}
	if paths := h.vault.Paths(); len(paths) != 0 {
		t.Errorf("the client secret survived the server: %v", paths)
	}
}

func TestOutboundAddressControl(t *testing.T) {
	strict, err := netguard.New(netguard.Options{})
	if err != nil {
		t.Fatal(err)
	}
	h := newHubWithGuard(t, sampleUpstream(), true, strict)
	admin := h.token(t, "hub-admin", "mcp-admin")
	reader := h.token(t, "hub-reader", "mcp-sample-write")
	h.putPAT(t, reader, "pat-of-hub-reader")

	// The API refuses the address when the server is saved.
	for _, target := range []string{h.upstream.URL + "/mcp", "http://169.254.169.254/mcp", "http://[::ffff:127.0.0.1]:9/mcp"} {
		status, b := h.api(t, admin, http.MethodPost, "/api/v1/servers", map[string]any{"id": "loop", "displayName": "L", "url": target, "credentialKind": "pat"})
		if status != http.StatusUnprocessableEntity || b["code"] != "invalid_url" || !strings.Contains(b["error"].(string), "refuses") {
			t.Errorf("%s: %d %v", target, status, b)
		}
	}
	b := map[string]any{"id": "loop", "displayName": "L", "url": "https://mcp.corp.test/mcp", "credentialKind": "pat",
		"intermediary": map[string]any{"tokenUrl": "http://127.0.0.1:9/token", "clientId": "a", "clientSecret": "b"}}
	if status, got := h.api(t, admin, http.MethodPost, "/api/v1/servers", b); status != http.StatusUnprocessableEntity || got["code"] != "invalid_intermediary" {
		t.Errorf("token URL on loopback: %d %v", status, got)
	}

	// A server that is already stored, say before the policy tightened, is
	// refused when the hub dials it. The sample server of newHub is such a row.
	resp, body := rawCall(t, h, reader, "/mcp/sample", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`)
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("proxy path: %d %s", resp.StatusCode, body)
	}
	h.seedSampleTools(t)
	out := aggregatedGreetFor(t, h, reader, "sample")
	if !strings.Contains(out, "unavailable") {
		t.Errorf("aggregated path: %s", out)
	}
	if n := len(h.seen()); n != 0 {
		t.Errorf("the upstream saw %d requests that the guard should have stopped", n)
	}

	// The connection test says why.
	_, res := h.api(t, admin, http.MethodPost, "/api/v1/servers/sample/test", nil)
	if f, _ := res["failure"].(string); res["ok"] != false || !strings.HasPrefix(f, "dns: ") || !strings.Contains(f, "loopback") || !strings.Contains(f, "MCP_HUB_UPSTREAM_ALLOW") {
		t.Errorf("connection test: %v", res)
	}
}

func aggregatedGreetFor(t *testing.T, h *hub, token, server string) string {
	t.Helper()
	_, out := rawCall(t, h, token, "/mcp", nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+server+`__greet","arguments":{"name":"hub"}}}`)
	return out
}

// The answer to a refused PAT is rewritten into a tool error with status 200;
// the call log must still say the server refused it, on both endpoints.
func TestRefusedPATIsLoggedAsRefused(t *testing.T) {
	h := newHub(t, requirePAT(sampleUpstream()), true)
	k := newKong(t, h)
	admin := h.token(t, "hub-admin", "mcp-admin")
	reader := h.token(t, "hub-reader", "mcp-kong-write")
	if status, body := h.api(t, admin, http.MethodPost, "/api/v1/servers", k.serverBody(stubSecret)); status != http.StatusCreated {
		t.Fatalf("create = %d %v", status, body)
	}
	h.seedToolsFor(t, "kong")
	h.putPATFor(t, reader, "kong", "not-a-pat")

	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"greet","arguments":{"name":"hub"}}}`
	if _, out := rawCall(t, h, reader, "/mcp/kong", nil, call); !strings.Contains(out, `"isError":true`) || !strings.Contains(out, "refused your credentials") {
		t.Fatalf("/mcp/kong: %s", out)
	}
	if out := aggregatedGreet(t, h, reader); !strings.Contains(out, "refused your credentials") {
		t.Fatalf("/mcp: %s", out)
	}

	status, log := h.api(t, admin, http.MethodGet, "/api/v1/call-log?server=kong", nil)
	if status != http.StatusOK {
		t.Fatalf("call log = %d %v", status, log)
	}
	items, _ := log["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("call log entries = %v", log["items"])
	}
	for _, it := range items {
		if e := it.(map[string]any); e["tool"] != "greet" || e["status"] != "refused" {
			t.Errorf("entry = %v", e)
		}
	}
}
