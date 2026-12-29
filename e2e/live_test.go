package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aiwcorpo/mcp-hub/e2e/probe"
)

// Users of deploy/keycloak/mcp-hub-realm.json.
const (
	realmClient = "mcp-hub-cli"
	samplePAT   = "sample-dev-pat"
)

type live struct {
	t    *testing.T
	base string
	hc   *http.Client
}

func newLive(t *testing.T) *live {
	base := os.Getenv("MCP_HUB_E2E_BASE")
	if base == "" {
		t.Skip("MCP_HUB_E2E_BASE is not set, for example https://127.0.0.1:9443")
	}
	// The development certificate is self-signed.
	hc := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	return &live{t: t, base: strings.TrimRight(base, "/"), hc: hc}
}

// token logs a realm user in with the password grant, which only the
// development realm allows.
func (l *live) token(user string) string {
	l.t.Helper()
	form := url.Values{"grant_type": {"password"}, "client_id": {realmClient}, "username": {user}, "password": {user + "-dev-password"}, "scope": {"openid"}}
	realm := os.Getenv("MCP_HUB_KEYCLOAK_REALM")
	if realm == "" {
		realm = "mcp-hub"
	}
	resp, err := l.hc.PostForm(l.base+"/auth/realms/"+realm+"/protocol/openid-connect/token", form)
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error_description"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 || out.AccessToken == "" {
		l.t.Fatalf("token for %s: %d %s", user, resp.StatusCode, out.Error)
	}
	return out.AccessToken
}

func (l *live) api(token, method, path string, body any) (int, map[string]any) {
	l.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, l.base+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := l.hc.Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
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

// TestLiveFlow runs the stage 1 scenario against the running dev stack with
// the idp profile: an administrator registers the sample server through the
// API, a user stores a PAT, and the user calls the server with a token of the
// identity provider. The sample server only answers to that PAT.
func TestLiveFlow(t *testing.T) {
	l := newLive(t)
	admin := l.token("hub-admin")
	writer := l.token("hub-writer")
	nogroup := l.token("hub-nogroup")

	if status, _ := l.api(admin, "DELETE", "/api/v1/servers/sample", nil); status != 204 && status != 404 {
		t.Fatalf("cleanup = %d", status)
	}
	status, body := l.api(admin, "POST", "/api/v1/servers", map[string]any{
		"id": "sample", "displayName": "Sample server", "url": "http://sample:8080/mcp", "credentialKind": "pat",
	})
	if status != 201 {
		t.Fatalf("create server = %d %v", status, body)
	}
	if status, _ := l.api(writer, "POST", "/api/v1/servers", map[string]any{"id": "mine"}); status != 403 {
		t.Fatalf("a user created a server: %d", status)
	}

	call := func(token string) (*probe.Result, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		hc := &http.Client{Transport: bearer{token: token, next: l.hc.Transport}}
		return probe.Run(ctx, l.base+"/mcp/sample", hc, 4, 300*time.Millisecond)
	}

	if _, err := call(writer); err == nil {
		t.Fatal("hub-writer called the server before storing a credential")
	}
	if status, _ := l.api(writer, "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": "wrong-pat"}); status != 200 {
		t.Fatalf("store wrong PAT = %d", status)
	}
	if _, err := call(writer); err == nil {
		t.Fatal("the server accepted a wrong PAT")
	}
	if status, _ := l.api(writer, "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": samplePAT}); status != 200 {
		t.Fatalf("store PAT = %d", status)
	}
	res, err := call(writer)
	if err != nil {
		t.Fatal(err)
	}
	if res.GreetResult != "hello, hub" || res.FinalSteps != 4 {
		t.Fatalf("result = %+v", res)
	}
	if err := res.Streamed(4, 300*time.Millisecond); err != nil {
		t.Error(err)
	}

	if _, err := call(nogroup); err == nil {
		t.Fatal("hub-nogroup has no group for the server and still got through")
	}

	status, body = l.api(admin, "GET", "/api/v1/call-log?server=sample", nil)
	items, _ := body["items"].([]any)
	if status != 200 || len(items) == 0 {
		t.Fatalf("call log = %d %v", status, body)
	}
	first := items[0].(map[string]any)
	if fmt.Sprint(first["userName"]) != "hub-writer" {
		t.Errorf("newest call is by %v, want hub-writer", first["userName"])
	}
	t.Logf("tools=%v call=%s progress at %v, %d call-log entries", res.Tools, res.CallTook, res.ProgressAt, len(items))
}

func (l *live) tools(token, path string) ([]string, *mcp.ClientSession) {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "0"}, nil)
	hc := &http.Client{Transport: bearer{token: token, next: l.hc.Transport}}
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: l.base + path, HTTPClient: hc, DisableStandaloneSSE: true}, nil)
	if err != nil {
		l.t.Fatalf("connect %s: %v", path, err)
	}
	l.t.Cleanup(func() { _ = session.Close() })
	res, err := session.ListTools(ctx, nil)
	if err != nil {
		l.t.Fatalf("tools/list %s: %v", path, err)
	}
	names := []string{}
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names, session
}

// TestLiveRoles runs the stage 2 scenario: three users in different groups of
// the realm see different tools of the sample server, on its own endpoint and
// on the aggregated one, and a call above their role is refused.
func TestLiveRoles(t *testing.T) {
	l := newLive(t)
	admin := l.token("hub-admin")
	users := map[string]string{"hub-reader": l.token("hub-reader"), "hub-writer": l.token("hub-writer"), "erin": l.token("erin")}
	nogroup := l.token("hub-nogroup")

	if status, _ := l.api(admin, "DELETE", "/api/v1/servers/sample", nil); status != 204 && status != 404 {
		t.Fatalf("cleanup = %d", status)
	}
	if status, body := l.api(admin, "POST", "/api/v1/servers", map[string]any{
		"id": "sample", "displayName": "Sample server", "url": "http://sample:8080/mcp", "credentialKind": "pat",
	}); status != 201 {
		t.Fatalf("create server = %d %v", status, body)
	}
	for name, token := range users {
		if status, _ := l.api(token, "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": samplePAT}); status != 200 {
			t.Fatalf("store PAT of %s = %d", name, status)
		}
	}

	wantOwn := map[string][]string{"hub-reader": {"greet"}, "hub-writer": {"countdown", "greet"}, "erin": {"countdown", "greet", "wipe"}}
	for _, name := range []string{"hub-reader", "hub-writer", "erin"} {
		got, _ := l.tools(users[name], "/mcp/sample")
		if !slices.Equal(got, wantOwn[name]) {
			t.Errorf("%s sees %v on /mcp/sample, want %v", name, got, wantOwn[name])
		}
		var wantAgg []string
		for _, n := range wantOwn[name] {
			wantAgg = append(wantAgg, "sample__"+n)
		}
		if got, _ := l.tools(users[name], "/mcp"); !slices.Equal(got, wantAgg) {
			t.Errorf("%s sees %v on /mcp, want %v", name, got, wantAgg)
		}
	}
	if got, _ := l.tools(nogroup, "/mcp"); len(got) != 0 {
		t.Errorf("hub-nogroup sees %v on /mcp", got)
	}

	call := func(s *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatalf("call %s: %v", tool, err)
		}
		var text string
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				text += tc.Text
			}
		}
		return text, res.IsError
	}
	_, readerOwn := l.tools(users["hub-reader"], "/mcp/sample")
	_, readerAgg := l.tools(users["hub-reader"], "/mcp")
	_, erinAgg := l.tools(users["erin"], "/mcp")
	if text, isErr := call(readerOwn, "wipe", map[string]any{"item": "x"}); !isErr {
		t.Errorf("hub-reader called wipe on /mcp/sample: %s", text)
	}
	if text, isErr := call(readerAgg, "sample__countdown", map[string]any{"steps": 1, "delay_ms": 0}); !isErr {
		t.Errorf("hub-reader called countdown on /mcp: %s", text)
	}
	if text, isErr := call(readerAgg, "sample__greet", map[string]any{"name": "e2e"}); isErr || !strings.Contains(text, "hello, e2e") {
		t.Errorf("hub-reader greet on /mcp: error=%v %s", isErr, text)
	}
	if text, isErr := call(erinAgg, "sample__wipe", map[string]any{"item": "tmp"}); isErr || !strings.Contains(text, "tmp") {
		t.Errorf("erin wipe on /mcp: error=%v %s", isErr, text)
	}

	status, body := l.api(admin, "PUT", "/api/v1/servers/sample/tools/countdown/class", map[string]any{"class": "destructive"})
	if status != 200 || body["overridden"] != true {
		t.Fatalf("override = %d %v", status, body)
	}
	if got, _ := l.tools(users["hub-writer"], "/mcp/sample"); !slices.Equal(got, []string{"greet"}) {
		t.Errorf("hub-writer sees %v after the override", got)
	}
	if status, _ := l.api(admin, "DELETE", "/api/v1/servers/sample/tools/countdown/class", nil); status != 200 {
		t.Fatalf("clear override = %d", status)
	}
	if got, _ := l.tools(users["hub-writer"], "/mcp/sample"); !slices.Equal(got, []string{"countdown", "greet"}) {
		t.Errorf("hub-writer sees %v after clearing the override", got)
	}

	status, body = l.api(admin, "GET", "/api/v1/admin-log?limit=100", nil)
	actions := map[string]bool{}
	for _, it := range body["items"].([]any) {
		if m := it.(map[string]any); m["targetType"] == "tool" {
			actions[fmt.Sprint(m["action"])] = true
		}
	}
	if status != 200 || !actions["tool.discovered"] || !actions["tool.class_set"] || !actions["tool.override_cleared"] {
		t.Errorf("admin log = %d, tool actions %v", status, actions)
	}
}

const (
	stubClientID = "hub-dev"
	stubSecret   = "hub-dev-client-secret"
)

func stubServer(secret string) map[string]any {
	return map[string]any{
		"id": "sample", "displayName": "Sample behind the stub", "url": "http://intermediary:8080/mcp", "credentialKind": "pat",
		"intermediary": map[string]any{"tokenUrl": "http://intermediary:8080/oauth/token", "clientId": stubClientID, "clientSecret": secret},
	}
}

// TestLiveIntermediary runs the stage 3 scenario: the sample server sits behind
// the intermediary stub of the development stack, which hands out client
// credentials tokens and moves X-MCP-Credential into Authorization. A user's
// PAT must get through the combination, and the connection test must name the
// step that breaks.
func TestLiveIntermediary(t *testing.T) {
	l := newLive(t)
	admin := l.token("hub-admin")
	writer := l.token("hub-writer")

	if status, _ := l.api(admin, "DELETE", "/api/v1/servers/sample", nil); status != 204 && status != 404 {
		t.Fatalf("cleanup = %d", status)
	}
	status, body := l.api(admin, "POST", "/api/v1/servers", stubServer(stubSecret))
	if status != 201 {
		t.Fatalf("create server = %d %v", status, body)
	}
	if raw, _ := json.Marshal(body); strings.Contains(string(raw), stubSecret) {
		t.Fatal("the client secret came back from the API")
	}
	for name, token := range map[string]string{"hub-admin": admin, "hub-writer": writer} {
		if status, _ := l.api(token, "PUT", "/api/v1/servers/sample/credential", map[string]any{"token": samplePAT}); status != 200 {
			t.Fatalf("%s: store PAT = %d", name, status)
		}
	}

	steps := func(res map[string]any) string {
		var parts []string
		for _, s := range res["steps"].([]any) {
			m := s.(map[string]any)
			parts = append(parts, fmt.Sprintf("%v=%v", m["name"], m["status"]))
		}
		return strings.Join(parts, " ")
	}
	status, res := l.api(admin, "POST", "/api/v1/servers/sample/test", nil)
	if status != 200 || res["ok"] != true || steps(res) != "dns=ok tls=skipped intermediary_token=ok initialize=ok tools_list=ok" {
		t.Fatalf("connection test = %d %v", status, res)
	}

	call := func() (*probe.Result, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		hc := &http.Client{Transport: bearer{token: writer, next: l.hc.Transport}}
		return probe.Run(ctx, l.base+"/mcp/sample", hc, 3, 200*time.Millisecond)
	}
	out, err := call()
	if err != nil {
		t.Fatal(err)
	}
	if out.GreetResult != "hello, hub" || out.FinalSteps != 3 {
		t.Fatalf("result = %+v", out)
	}

	bad := stubServer("not-the-secret")
	delete(bad, "id")
	if status, b := l.api(admin, "PUT", "/api/v1/servers/sample", bad); status != 200 {
		t.Fatalf("update = %d %v", status, b)
	}
	_, res = l.api(admin, "POST", "/api/v1/servers/sample/test", nil)
	if res["ok"] != false || steps(res) != "dns=ok tls=skipped intermediary_token=failed initialize=skipped tools_list=skipped" || !strings.Contains(fmt.Sprint(res["failure"]), "client secret") {
		t.Fatalf("connection test with a wrong secret = %v", res)
	}
	if _, err := call(); err == nil {
		t.Fatal("a call went through with a client secret the intermediary rejects")
	}

	good := stubServer(stubSecret)
	delete(good, "id")
	if status, b := l.api(admin, "PUT", "/api/v1/servers/sample", good); status != 200 {
		t.Fatalf("restore = %d %v", status, b)
	}
	if _, err := call(); err != nil {
		t.Fatalf("after restoring the secret: %v", err)
	}
}
