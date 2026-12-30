package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/aiwcorpo/mcp-hub/api"
	"github.com/aiwcorpo/mcp-hub/internal/access"
	iapi "github.com/aiwcorpo/mcp-hub/internal/api"
	"github.com/aiwcorpo/mcp-hub/internal/calllog"
	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/login"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
	"github.com/aiwcorpo/mcp-hub/internal/vault"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type tokenMap map[string]*access.Principal

func (m tokenMap) VerifyAccessToken(_ context.Context, raw string) (*access.Principal, error) {
	if p, ok := m[raw]; ok {
		return p, nil
	}
	return nil, access.ErrInvalidToken
}

type env struct {
	srv   *httptest.Server
	st    *memory.Store
	vault *vault.Memory
	mgr   *login.Manager
}

func newEnv(t *testing.T, allowPlain bool) *env {
	t.Helper()
	st := memory.New()
	v := vault.NewMemory()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	mgr := login.New(st, nil, "mcp-", srv.URL, quiet)
	tokens := tokenMap{
		"hub-admin":  access.NewPrincipal("sub-hub-admin", "hub-admin", "", "", []string{"mcp-admin"}, "mcp-"),
		"hub-reader": access.NewPrincipal("sub-hub-reader", "hub-reader", "", "", []string{"mcp-sample-read", "mcp-other-x"}, "mcp-"),
		"hub-writer": access.NewPrincipal("sub-hub-writer", "hub-writer", "", "", nil, "mcp-"),
	}
	a := &iapi.API{
		Store: st, Creds: &credentials.Service{Store: st, Vault: v}, Login: mgr, Verifier: tokens,
		Calls: &calllog.Recorder{Store: st, Log: quiet}, GroupPrefix: "mcp-", AllowPlainHTTP: allowPlain, PublicClientID: "mcp-hub-cli", Log: quiet,
	}
	mux := http.NewServeMux()
	mgr.Register(mux)
	a.Register(mux)
	srv.Config.Handler = mux
	return &env{srv: srv, st: st, vault: v, mgr: mgr}
}

func (e *env) do(t *testing.T, token, method, path string, body any) (int, map[string]any, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, string(raw)
}

func serverBody(id string) map[string]any {
	return map[string]any{"id": id, "displayName": "Sample " + id, "url": "https://mcp.corp.test/mcp", "credentialKind": "pat"}
}

func TestRoutesMatchOpenAPI(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(spec.OpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	methods := map[string]bool{"get": true, "put": true, "post": true, "delete": true, "patch": true}
	var inSpec []string
	for p, ops := range doc.Paths {
		for m := range ops {
			if methods[m] {
				inSpec = append(inSpec, strings.ToUpper(m)+" /api/v1"+p)
			}
		}
	}
	var inCode []string
	for _, r := range iapi.Routes() {
		inCode = append(inCode, r.Method+" "+r.Path)
	}
	sort.Strings(inSpec)
	sort.Strings(inCode)
	if strings.Join(inSpec, "\n") != strings.Join(inCode, "\n") {
		t.Fatalf("openapi.yaml and the routes differ\nspec:\n%s\ncode:\n%s", strings.Join(inSpec, "\n"), strings.Join(inCode, "\n"))
	}
}

func TestOpenAPIFileOnDiskIsTheEmbeddedOne(t *testing.T) {
	disk, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(disk, spec.OpenAPI) {
		t.Fatal("embedded document differs from api/openapi.yaml")
	}
	e := newEnv(t, false)
	status, _, raw := e.do(t, "", "GET", "/api/v1/openapi.yaml", nil)
	if status != 200 || !strings.HasPrefix(raw, "openapi: 3.0.3") {
		t.Fatalf("served document = %d %.20s", status, raw)
	}
}

func TestServerLifecycleAsAdmin(t *testing.T) {
	e := newEnv(t, false)

	status, body, _ := e.do(t, "hub-admin", "POST", "/api/v1/servers", serverBody("sample"))
	if status != 201 {
		t.Fatalf("create = %d %v", status, body)
	}
	groups := body["groups"].(map[string]any)
	if groups["read"] != "mcp-sample-read" || groups["write"] != "mcp-sample-write" || groups["destructive"] != "mcp-sample-destructive" {
		t.Fatalf("groups = %v", groups)
	}
	if status, _, _ := e.do(t, "hub-admin", "POST", "/api/v1/servers", serverBody("sample")); status != 409 {
		t.Fatalf("duplicate = %d", status)
	}

	upd := map[string]any{"displayName": "Renamed", "url": "https://other.corp.test/mcp", "credentialKind": "pat"}
	status, body, _ = e.do(t, "hub-admin", "PUT", "/api/v1/servers/sample", upd)
	if status != 200 || body["displayName"] != "Renamed" || body["url"] != "https://other.corp.test/mcp" {
		t.Fatalf("update = %d %v", status, body)
	}
	upd["id"] = "changed"
	if status, _, _ := e.do(t, "hub-admin", "PUT", "/api/v1/servers/sample", upd); status != 422 {
		t.Fatalf("id change = %d, want 422", status)
	}
	if status, _, _ := e.do(t, "hub-admin", "PUT", "/api/v1/servers/missing", map[string]any{"displayName": "x", "url": "https://x.test", "credentialKind": "pat"}); status != 404 {
		t.Fatalf("update missing = %d", status)
	}

	status, body, _ = e.do(t, "hub-admin", "GET", "/api/v1/admin-log", nil)
	items := body["items"].([]any)
	if status != 200 || len(items) != 2 || items[0].(map[string]any)["action"] != "server.update" {
		t.Fatalf("admin log = %d %v", status, body)
	}
	detail := items[0].(map[string]any)["detail"].(map[string]any)
	if detail["displayName"].(map[string]any)["to"] != "Renamed" {
		t.Fatalf("update audit lacks the change: %v", detail)
	}

	if status, _, _ := e.do(t, "hub-admin", "DELETE", "/api/v1/servers/sample", nil); status != 204 {
		t.Fatalf("delete = %d", status)
	}
	if status, _, _ := e.do(t, "hub-admin", "GET", "/api/v1/servers/sample", nil); status != 404 {
		t.Fatalf("get after delete = %d", status)
	}
	if status, _, _ := e.do(t, "hub-admin", "DELETE", "/api/v1/servers/sample", nil); status != 404 {
		t.Fatalf("second delete = %d", status)
	}
}

func TestServerValidation(t *testing.T) {
	e := newEnv(t, false)
	with := func(k string, v any) map[string]any { b := serverBody("sample"); b[k] = v; return b }
	cases := map[string]struct {
		body map[string]any
		code string
	}{
		"id too short":      {with("id", "a"), "invalid_id"},
		"id upper case":     {with("id", "Sample"), "invalid_id"},
		"id leading hyphen": {with("id", "-ab"), "invalid_id"},
		"empty name":        {with("displayName", "  "), "invalid_displayName"},
		"control in name":   {with("displayName", "a\nb"), "invalid_displayName"},
		"http":              {with("url", "http://mcp.corp.test/mcp"), "invalid_url"},
		"userinfo":          {with("url", "https://u:p@mcp.corp.test/mcp"), "invalid_url"},
		"query":             {with("url", "https://mcp.corp.test/mcp?x=1"), "invalid_url"},
		"fragment":          {with("url", "https://mcp.corp.test/mcp#f"), "invalid_url"},
		"not a url":         {with("url", "mcp.corp.test"), "invalid_url"},
		"ftp":               {with("url", "ftp://mcp.corp.test/"), "invalid_url"},
		"none refused":      {with("credentialKind", "none"), "invalid_credentialKind"},
		"oauth no client":   {with("credentialKind", "oauth"), "invalid_oauth"},
		"unknown kind":      {with("credentialKind", "magic"), "invalid_credentialKind"},
	}
	for name, tc := range cases {
		status, body, _ := e.do(t, "hub-admin", "POST", "/api/v1/servers", tc.body)
		if status != 422 || body["code"] != tc.code {
			t.Errorf("%s: %d %v, want 422 %s", name, status, body, tc.code)
		}
	}
	if status, _, _ := e.do(t, "hub-admin", "POST", "/api/v1/servers", map[string]any{"id": "sample", "bogus": 1}); status != 400 {
		t.Errorf("unknown field = %d, want 400", status)
	}

	plain := newEnv(t, true)
	b := serverBody("local")
	b["url"] = "http://sample:8080/mcp"
	b["credentialKind"] = "none"
	if status, body, _ := plain.do(t, "hub-admin", "POST", "/api/v1/servers", b); status != 201 {
		t.Errorf("plain http with the test switch = %d %v", status, body)
	}
}

func TestAuthorization(t *testing.T) {
	e := newEnv(t, false)
	e.do(t, "hub-admin", "POST", "/api/v1/servers", serverBody("sample"))
	e.do(t, "hub-admin", "POST", "/api/v1/servers", serverBody("secret"))

	if status, _, _ := e.do(t, "", "GET", "/api/v1/servers", nil); status != 401 {
		t.Errorf("anonymous list = %d", status)
	}
	if status, _, _ := e.do(t, "forged", "GET", "/api/v1/servers", nil); status != 401 {
		t.Errorf("bad token list = %d", status)
	}
	if status, _, _ := e.do(t, "hub-reader", "POST", "/api/v1/servers", serverBody("mine")); status != 403 {
		t.Errorf("non-admin create = %d", status)
	}
	if status, _, _ := e.do(t, "hub-reader", "DELETE", "/api/v1/servers/sample", nil); status != 403 {
		t.Errorf("non-admin delete = %d", status)
	}
	for _, p := range []string{"/api/v1/call-log", "/api/v1/admin-log"} {
		if status, _, _ := e.do(t, "hub-reader", "GET", p, nil); status != 403 {
			t.Errorf("non-admin %s = %d", p, status)
		}
	}

	status, body, _ := e.do(t, "hub-reader", "GET", "/api/v1/servers", nil)
	items := body["items"].([]any)
	if status != 200 || len(items) != 1 || items[0].(map[string]any)["id"] != "sample" || items[0].(map[string]any)["role"] != "read" {
		t.Fatalf("hub-reader's list = %d %v", status, body)
	}
	if _, has := items[0].(map[string]any)["groups"]; has {
		t.Error("group names shown to a non-admin")
	}
	if status, _, _ := e.do(t, "hub-reader", "GET", "/api/v1/servers/secret", nil); status != 404 {
		t.Errorf("invisible server = %d, want 404", status)
	}
	if status, body, _ := e.do(t, "hub-writer", "GET", "/api/v1/servers", nil); status != 200 || len(body["items"].([]any)) != 0 {
		t.Errorf("hub-writer's list = %d %v", status, body)
	}
	if status, _, _ := e.do(t, "hub-admin", "GET", "/api/v1/nothing", nil); status != 404 {
		t.Errorf("unknown api route = %d", status)
	}
}

func TestPATLifecycle(t *testing.T) {
	e := newEnv(t, false)
	e.do(t, "hub-admin", "POST", "/api/v1/servers", serverBody("sample"))

	status, body, _ := e.do(t, "hub-reader", "GET", "/api/v1/servers/sample/credential", nil)
	if status != 200 || body["connected"] != false {
		t.Fatalf("before = %d %v", status, body)
	}
	status, body, raw := e.do(t, "hub-reader", "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": "glpat-supersecret"})
	if status != 200 || body["connected"] != true || strings.Contains(raw, "supersecret") {
		t.Fatalf("put = %d %s", status, raw)
	}
	if len(e.vault.Paths()) != 1 {
		t.Fatalf("vault paths = %v", e.vault.Paths())
	}
	data, _ := e.vault.Get(context.Background(), e.vault.Paths()[0])
	if data["token"] != "glpat-supersecret" {
		t.Fatalf("vault holds %v", data)
	}

	_, body, raw = e.do(t, "hub-reader", "GET", "/api/v1/servers", nil)
	if body["items"].([]any)[0].(map[string]any)["connected"] != true || strings.Contains(raw, "supersecret") {
		t.Fatalf("list after put: %s", raw)
	}
	_, body, _ = e.do(t, "hub-reader", "GET", "/api/v1/connections", nil)
	if len(body["items"].([]any)) != 1 {
		t.Fatalf("connections = %v", body)
	}
	if _, body, _ := e.do(t, "hub-admin", "GET", "/api/v1/servers/sample/credential", nil); body["connected"] != false {
		t.Fatal("hub-admin sees hub-reader's connection")
	}

	for name, tok := range map[string]string{"empty": "", "space": "a b", "newline": "a\nb"} {
		if status, _, _ := e.do(t, "hub-reader", "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": tok}); status != 422 {
			t.Errorf("%s token = %d", name, status)
		}
	}
	if status, _, _ := e.do(t, "hub-writer", "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": "x"}); status != 404 {
		t.Errorf("user without a group stores a token: %d", status)
	}

	if status, _, _ := e.do(t, "hub-reader", "DELETE", "/api/v1/servers/sample/credential", nil); status != 204 {
		t.Fatalf("delete = %d", status)
	}
	if len(e.vault.Paths()) != 0 {
		t.Fatalf("secret left in the vault: %v", e.vault.Paths())
	}
}

func TestChangingKindOrDeletingServerRemovesSecrets(t *testing.T) {
	e := newEnv(t, true)
	e.do(t, "hub-admin", "POST", "/api/v1/servers", serverBody("sample"))
	e.do(t, "hub-reader", "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": "t1"})
	e.do(t, "hub-admin", "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": "t2"})
	if len(e.vault.Paths()) != 2 {
		t.Fatalf("paths = %v", e.vault.Paths())
	}

	upd := map[string]any{"displayName": "S", "url": "http://sample:8080/mcp", "credentialKind": "none"}
	if status, _, _ := e.do(t, "hub-admin", "PUT", "/api/v1/servers/sample", upd); status != 200 {
		t.Fatalf("switch to none = %d", status)
	}
	if len(e.vault.Paths()) != 0 {
		t.Fatalf("secrets survived the kind change: %v", e.vault.Paths())
	}
	if status, body, _ := e.do(t, "hub-reader", "GET", "/api/v1/servers/sample/credential", nil); status != 409 || body["code"] != "no_pat" {
		t.Fatalf("credential of a none server = %d %v", status, body)
	}

	upd["credentialKind"] = "pat"
	e.do(t, "hub-admin", "PUT", "/api/v1/servers/sample", upd)
	e.do(t, "hub-reader", "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": "t3"})
	e.do(t, "hub-admin", "DELETE", "/api/v1/servers/sample", nil)
	if len(e.vault.Paths()) != 0 {
		t.Fatalf("secrets survived the server delete: %v", e.vault.Paths())
	}
}

func TestCallLogForAdmin(t *testing.T) {
	e := newEnv(t, false)
	for i := 0; i < 3; i++ {
		_ = e.st.AppendCall(context.Background(), store.Call{UserSub: "u", ServerID: "sample", Tool: "t", Status: "ok"})
	}
	status, body, _ := e.do(t, "hub-admin", "GET", "/api/v1/call-log?limit=2", nil)
	if status != 200 || len(body["items"].([]any)) != 2 || body["next"].(float64) != 2 {
		t.Fatalf("page 1 = %d %v", status, body)
	}
	_, body, _ = e.do(t, "hub-admin", "GET", "/api/v1/call-log?limit=2&before=2", nil)
	if len(body["items"].([]any)) != 1 || body["next"].(float64) != 0 {
		t.Fatalf("page 2 = %v", body)
	}
	// 2^32+2 would become 2 if it were converted before the bound.
	_, body, _ = e.do(t, "hub-admin", "GET", "/api/v1/call-log?limit=4294967298", nil)
	if len(body["items"].([]any)) != 3 || body["next"].(float64) != 0 {
		t.Fatalf("huge limit = %v", body)
	}
}

func TestSessionCookieNeedsCSRFToken(t *testing.T) {
	e := newEnv(t, false)
	pwFile := filepath.Join(t.TempDir(), "pw")
	_ = os.WriteFile(pwFile, []byte("pw-for-test"), 0o600)
	if err := login.EnsureBootstrapAdmin(context.Background(), e.st, pwFile, quiet); err != nil {
		t.Fatal(err)
	}

	jar, _ := cookiejar.New(nil)
	c := e.srv.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.PostForm(e.srv.URL+"/auth/local", url.Values{"username": {"admin"}, "password": {"pw-for-test"}})
	if err != nil || resp.StatusCode != 303 {
		t.Fatalf("login = %v %v", resp, err)
	}
	resp.Body.Close()

	get := func(path string) map[string]any {
		resp, err := c.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	sess := get("/api/v1/session")
	if sess["authenticated"] != true || sess["localLogin"] != true || sess["user"].(map[string]any)["admin"] != true {
		t.Fatalf("session = %v", sess)
	}
	csrf := sess["csrfToken"].(string)

	post := func(token string) int {
		b, _ := json.Marshal(serverBody("viacookie"))
		req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/servers", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set(login.CSRFHeader, token)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := post(""); s != 403 {
		t.Fatalf("POST without CSRF token = %d", s)
	}
	if s := post("wrong"); s != 403 {
		t.Fatalf("POST with a wrong CSRF token = %d", s)
	}
	if s := post(csrf); s != 201 {
		t.Fatalf("POST with the CSRF token = %d", s)
	}
	if body := get("/api/v1/servers"); len(body["items"].([]any)) != 1 {
		t.Fatalf("list via cookie = %v", body)
	}

	anon, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/session", nil)
	r, _ := (&http.Client{Transport: c.Transport}).Do(anon)
	var out map[string]any
	_ = json.NewDecoder(r.Body).Decode(&out)
	r.Body.Close()
	if r.StatusCode != 200 || out["authenticated"] != false || out["loginUrl"] != "/auth/login" || out["publicClientId"] != "mcp-hub-cli" {
		t.Fatalf("anonymous session = %d %v", r.StatusCode, out)
	}
}

func TestChangingOriginRemovesSecrets(t *testing.T) {
	e := newEnv(t, true)
	e.do(t, "hub-admin", "POST", "/api/v1/servers", serverBody("sample"))
	e.do(t, "hub-reader", "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": "t1"})

	samePlace := serverBody("sample")
	samePlace["url"] = "https://mcp.corp.test/other/path"
	if status, _, _ := e.do(t, "hub-admin", "PUT", "/api/v1/servers/sample", samePlace); status != 200 {
		t.Fatalf("path change = %d", status)
	}
	if len(e.vault.Paths()) != 1 {
		t.Fatalf("a path change must keep secrets: %v", e.vault.Paths())
	}

	moved := serverBody("sample")
	moved["url"] = "https://other.corp.test/mcp"
	if status, _, _ := e.do(t, "hub-admin", "PUT", "/api/v1/servers/sample", moved); status != 200 {
		t.Fatalf("origin change = %d", status)
	}
	if len(e.vault.Paths()) != 0 {
		t.Fatalf("secrets survived the origin change: %v", e.vault.Paths())
	}
}

func oauthServerBody(id string) map[string]any {
	b := serverBody(id)
	b["credentialKind"] = "oauth"
	b["oauth"] = map[string]any{
		"authorizationUrl": "https://as.corp.test/authorize", "tokenUrl": "https://as.corp.test/token",
		"clientId": "hub", "clientSecret": "s3cret", "scope": "mcp.read", "resource": "https://mcp.corp.test/mcp",
	}
	return b
}

func TestOAuthServerValidation(t *testing.T) {
	e := newEnv(t, false)
	with := func(k string, v any) map[string]any {
		b := oauthServerBody("sample")
		b["oauth"].(map[string]any)[k] = v
		return b
	}
	cases := map[string]map[string]any{
		"no client id":         with("clientId", ""),
		"authorization only":   with("tokenUrl", ""),
		"http token endpoint":  with("tokenUrl", "http://as.corp.test/token"),
		"userinfo in endpoint": with("authorizationUrl", "https://u:p@as.corp.test/authorize"),
		"control in scope":     with("scope", "a\nb"),
		"control in secret":    with("clientSecret", "a\nb"),
		"flag without issuer":  with("issParameterSupported", true),
		"issuer with query":    with("issuer", "https://as.corp.test/?x=1"),
		"no section":           func() map[string]any { b := oauthServerBody("sample"); delete(b, "oauth"); return b }(),
		"nothing to discover":  with("tokenUrl", ""),
		"discovery unavailable": func() map[string]any {
			b := with("tokenUrl", "")
			b["oauth"].(map[string]any)["authorizationUrl"] = ""
			return b
		}(),
	}
	for name, body := range cases {
		status, got, _ := e.do(t, "hub-admin", "POST", "/api/v1/servers", body)
		if status != 422 || got["code"] != "invalid_oauth" {
			t.Errorf("%s: %d %v, want 422 invalid_oauth", name, status, got)
		}
	}
}

func TestOAuthClientChangeNeedsSecretOrPublicMarker(t *testing.T) {
	e := newEnv(t, false)
	if status, _, _ := e.do(t, "hub-admin", "POST", "/api/v1/servers", oauthServerBody("sample")); status != 201 {
		t.Fatal("create")
	}
	change := func(mut func(o map[string]any)) (int, map[string]any) {
		b := oauthServerBody("sample")
		o := b["oauth"].(map[string]any)
		o["clientId"] = "other"
		mut(o)
		status, got, _ := e.do(t, "hub-admin", "PUT", "/api/v1/servers/sample", b)
		return status, got
	}
	if status, got := change(func(o map[string]any) { delete(o, "clientSecret") }); status != 422 || got["code"] != "invalid_oauth" {
		t.Fatalf("new client id without a secret = %d %v", status, got)
	}
	if p := e.vault.Paths(); len(p) != 1 {
		t.Fatalf("the refused edit touched the vault: %v", p)
	}
	if status, got := change(func(o map[string]any) { delete(o, "clientSecret"); o["publicClient"] = true }); status != 200 {
		t.Fatalf("explicit public client = %d %v", status, got)
	}
}

func TestOAuthServerLifecycle(t *testing.T) {
	e := newEnv(t, false)
	status, body, raw := e.do(t, "hub-admin", "POST", "/api/v1/servers", oauthServerBody("sample"))
	if status != 201 || strings.Contains(raw, "s3cret") {
		t.Fatalf("create = %d %s", status, raw)
	}
	if cfg, _ := body["oauth"].(map[string]any); cfg["clientId"] != "hub" || cfg["tokenUrl"] != "https://as.corp.test/token" {
		t.Fatalf("oauth in response = %v", body["oauth"])
	}
	if p := e.vault.Paths(); len(p) != 1 || p[0] != "oauth-client/sample" {
		t.Fatalf("vault paths = %v", p)
	}
	if _, got, _ := e.do(t, "hub-reader", "GET", "/api/v1/servers/sample", nil); got["oauth"] != nil {
		t.Fatalf("a user sees the OAuth client: %v", got["oauth"])
	}

	if status, body, _ := e.do(t, "hub-reader", "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": "pat"}); status != 409 {
		t.Fatalf("PAT on an OAuth server = %d %v", status, body)
	}
	if status, body, _ := e.do(t, "hub-reader", "GET", "/api/v1/servers/sample/credential", nil); status != 200 || body["kind"] != "oauth" || body["connected"] != false {
		t.Fatalf("credential status = %d %v", status, body)
	}
	if status, body, _ := e.do(t, "hub-reader", "POST", "/api/v1/servers/sample/oauth/authorize", nil); status != 400 || body["code"] != "session_required" {
		t.Fatalf("authorize with a bearer token = %d %v", status, body)
	}

	upd := serverBody("sample")
	if status, _, _ := e.do(t, "hub-admin", "PUT", "/api/v1/servers/sample", upd); status != 200 {
		t.Fatalf("switch to pat = %d", status)
	}
	if p := e.vault.Paths(); len(p) != 0 {
		t.Fatalf("the client secret stayed after leaving oauth: %v", p)
	}
	if status, _, _ := e.do(t, "hub-admin", "POST", "/api/v1/servers", oauthServerBody("second")); status != 201 {
		t.Fatal("create second")
	}
	if status, _, _ := e.do(t, "hub-admin", "DELETE", "/api/v1/servers/second", nil); status != 204 {
		t.Fatal("delete second")
	}
	if p := e.vault.Paths(); len(p) != 0 {
		t.Fatalf("deleting the server left %v", p)
	}
}

func TestOAuthPublicMarkerDropsStoredSecret(t *testing.T) {
	e := newEnv(t, false)
	if status, _, _ := e.do(t, "hub-admin", "POST", "/api/v1/servers", oauthServerBody("sample")); status != 201 {
		t.Fatal("create")
	}
	b := oauthServerBody("sample")
	o := b["oauth"].(map[string]any)
	delete(o, "clientSecret")
	o["publicClient"] = true
	if status, got, _ := e.do(t, "hub-admin", "PUT", "/api/v1/servers/sample", b); status != 200 {
		t.Fatalf("mark public = %d %v", status, got)
	}
	if p := e.vault.Paths(); len(p) != 0 {
		t.Fatalf("the secret of a client marked public is still stored: %v", p)
	}
}
