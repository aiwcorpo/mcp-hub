package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

type userSet struct{ reader, writer, erin, nogroup, admin string }

// threeUsers returns tokens of users with the read, write and destructive group
// of the sample server, one without any group and an administrator. Everyone
// but the last two stores the PAT the sample server is given.
func threeUsers(t *testing.T, h *hub) userSet {
	t.Helper()
	u := userSet{
		reader:  h.token(t, "hub-reader", "mcp-sample-read"),
		writer:  h.token(t, "hub-writer", "mcp-sample-write"),
		erin:    h.token(t, "erin", "mcp-sample-destructive"),
		nogroup: h.token(t, "hub-nogroup", "finance"),
		admin:   h.token(t, "hub-admin", "mcp-admin"),
	}
	for _, tok := range []string{u.reader, u.writer, u.erin} {
		h.putPAT(t, tok, "pat-"+tok[len(tok)-8:])
	}
	return u
}

func (h *hub) session(t *testing.T, token, path string, opts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, opts)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	s, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: h.srv.URL + path, HTTPClient: h.client(token), DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatalf("connect %s: %v", path, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func (h *hub) toolNames(t *testing.T, token, path string) []string {
	t.Helper()
	s := h.session(t, token, path, nil)
	res, err := s.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("tools/list %s: %v", path, err)
	}
	names := []string{}
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

func (h *hub) api(t *testing.T, token, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func callText(t *testing.T, s *mcp.ClientSession, name string, args map[string]any) (text string, isError bool) {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text += tc.Text
		}
	}
	return text, res.IsError
}

func TestThreeUsersSeeDifferentToolsOnOneServer(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)

	want := map[string][]string{
		"hub-reader": {"greet"},
		"hub-writer": {"countdown", "greet"},
		"erin":       {"countdown", "greet", "wipe"},
	}
	for name, token := range map[string]string{"hub-reader": u.reader, "hub-writer": u.writer, "erin": u.erin} {
		if got := h.toolNames(t, token, "/mcp/sample"); !slices.Equal(got, want[name]) {
			t.Errorf("%s sees %v on /mcp/sample, want %v", name, got, want[name])
		}
	}
}

func TestToolsCallIsCheckedAgainstTheClass(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)

	reader := h.session(t, u.reader, "/mcp/sample", nil)
	if _, err := reader.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	before := len(h.seen())

	// The reader never lists these tools, so only the check at call time stops the call.
	for _, tool := range []string{"countdown", "wipe"} {
		text, isErr := callText(t, reader, tool, map[string]any{"steps": 1, "delay_ms": 0, "item": "x"})
		if !isErr || !strings.Contains(text, "needs the") {
			t.Errorf("hub-reader called %s: error=%v text=%q", tool, isErr, text)
		}
	}
	if len(h.seen()) != before {
		t.Errorf("a refused call reached the upstream (%d requests before, %d after)", before, len(h.seen()))
	}
	if text, isErr := callText(t, reader, "greet", map[string]any{"name": "hub-reader"}); isErr {
		t.Errorf("greet refused: %s", text)
	}

	writer := h.session(t, u.writer, "/mcp/sample", nil)
	if text, isErr := callText(t, writer, "countdown", map[string]any{"steps": 1, "delay_ms": 0}); isErr {
		t.Errorf("hub-writer cannot call countdown: %s", text)
	}
	if text, isErr := callText(t, writer, "wipe", map[string]any{"item": "x"}); !isErr || !strings.Contains(text, "destructive") {
		t.Errorf("hub-writer called wipe: error=%v text=%q", isErr, text)
	}

	erin := h.session(t, u.erin, "/mcp/sample", nil)
	if text, isErr := callText(t, erin, "wipe", map[string]any{"item": "x"}); isErr || !strings.Contains(text, "x") {
		t.Errorf("erin cannot call wipe: %s", text)
	}

	calls, _ := h.st.ListCalls(context.Background(), store.CallFilter{})
	status := map[string]string{}
	for _, c := range calls {
		status[c.UserName+"/"+c.Tool] = c.Status + "/" + c.Class
	}
	for key, want := range map[string]string{
		"hub-reader/countdown": "denied/write", "hub-reader/wipe": "denied/destructive", "hub-reader/greet": "ok/read",
		"hub-writer/countdown": "ok/write", "hub-writer/wipe": "denied/destructive", "erin/wipe": "ok/destructive",
	} {
		if status[key] != want {
			t.Errorf("call log %s = %q, want %q", key, status[key], want)
		}
	}
}

func TestUnlistedToolNeedsDestructive(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)
	_, body := rpc(t, h, u.writer, "/mcp/sample", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"greet","arguments":{"name":"x"}}}`)
	if !strings.Contains(body, "has not been listed") {
		t.Fatalf("hub-writer called a tool the hub never saw: %s", body)
	}
	_, body = rpc(t, h, u.erin, "/mcp/sample", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"greet","arguments":{"name":"x"}}}`)
	if strings.Contains(body, "has not been listed") {
		t.Fatalf("a destructive role was refused: %s", body)
	}
}

func TestRequestSmugglingByDuplicateKeysIsRefused(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)
	h.toolNames(t, u.erin, "/mcp/sample")
	before := len(h.seen())
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"tools/list","params":{"name":"wipe","arguments":{"item":"x"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"greet","NAME":"wipe","arguments":{"item":"x"}}}`,
	} {
		resp, _ := rpc(t, h, u.reader, "/mcp/sample", body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status %d for %s", resp.StatusCode, body)
		}
	}
	if len(h.seen()) != before {
		t.Error("an ambiguous message reached the upstream")
	}
}

func TestResourcesAndPromptsNeedReadAndUnknownMethodsAreRefused(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)
	before := len(h.seen())
	_, body := rpc(t, h, u.erin, "/mcp/sample", `{"jsonrpc":"2.0","id":1,"method":"tasks/cancel","params":{}}`)
	if !strings.Contains(body, "method not allowed") {
		t.Errorf("unknown method: %s", body)
	}
	if len(h.seen()) != before {
		t.Error("an unknown method reached the upstream")
	}
	for _, method := range []string{"resources/list", "prompts/list"} {
		_, body := rpc(t, h, u.reader, "/mcp/sample", `{"jsonrpc":"2.0","id":1,"method":"`+method+`"}`)
		if strings.Contains(body, "role is required") || strings.Contains(body, "not allowed") {
			t.Errorf("%s refused for a reader: %s", method, body)
		}
	}
	if len(h.seen()) == before {
		t.Error("a reader's resources/list did not reach the upstream")
	}
	if resp, _ := rpc(t, h, u.nogroup, "/mcp/sample", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`); resp.StatusCode != 404 {
		t.Errorf("a user without a group got %d", resp.StatusCode)
	}
}

func TestAggregatedEndpointMergesToolsByRole(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)

	want := map[string][]string{
		"hub-reader": {"sample__greet"},
		"hub-writer": {"sample__countdown", "sample__greet"},
		"erin":       {"sample__countdown", "sample__greet", "sample__wipe"},
	}
	for name, token := range map[string]string{"hub-reader": u.reader, "hub-writer": u.writer, "erin": u.erin} {
		if got := h.toolNames(t, token, "/mcp"); !slices.Equal(got, want[name]) {
			t.Errorf("%s sees %v on /mcp, want %v", name, got, want[name])
		}
	}
	if got := h.toolNames(t, u.nogroup, "/mcp"); len(got) != 0 {
		t.Errorf("a user without groups sees %v", got)
	}
	if got := h.toolNames(t, u.admin, "/mcp"); len(got) != 0 {
		t.Errorf("an administrator without a server group sees %v", got)
	}

	for _, hd := range h.seen() {
		if !strings.HasPrefix(hd.Get("Authorization"), "Bearer pat-") {
			t.Fatalf("upstream Authorization = %q", hd.Get("Authorization"))
		}
	}
}

func TestAggregatedCallsUseOriginalNamesAndTheSameChecks(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)

	writer := h.session(t, u.writer, "/mcp", nil)
	if text, isErr := callText(t, writer, "sample__greet", map[string]any{"name": "agg"}); isErr || !strings.Contains(text, "hello, agg") {
		t.Fatalf("greet: error=%v text=%q", isErr, text)
	}
	if text, isErr := callText(t, writer, "sample__wipe", map[string]any{"item": "x"}); !isErr || !strings.Contains(text, "destructive") {
		t.Errorf("hub-writer called wipe: error=%v text=%q", isErr, text)
	}
	for _, name := range []string{"greet", "other__greet", "sample__missing", "__greet"} {
		if text, isErr := callText(t, writer, name, map[string]any{}); !isErr || text == "" {
			t.Errorf("%s: error=%v text=%q", name, isErr, text)
		}
	}
	erin := h.session(t, u.erin, "/mcp", nil)
	if text, isErr := callText(t, erin, "sample__wipe", map[string]any{"item": "gone"}); isErr || !strings.Contains(text, "gone") {
		t.Errorf("erin: error=%v text=%q", isErr, text)
	}

	calls, _ := h.st.ListCalls(context.Background(), store.CallFilter{})
	seen := map[string]bool{}
	for _, c := range calls {
		seen[c.UserName+"/"+c.Tool+"/"+c.Status] = true
	}
	for _, key := range []string{"hub-writer/greet/ok", "hub-writer/wipe/denied", "erin/wipe/ok"} {
		if !seen[key] {
			t.Errorf("call log lacks %s: %v", key, seen)
		}
	}
}

func TestAggregatedCallStreamsProgress(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)

	var mu sync.Mutex
	var arrivals []time.Duration
	var start time.Time
	s := h.session(t, u.writer, "/mcp", &mcp.ClientOptions{
		ProgressNotificationHandler: func(context.Context, *mcp.ProgressNotificationClientRequest) {
			mu.Lock()
			defer mu.Unlock()
			arrivals = append(arrivals, time.Since(start))
		},
	})
	params := &mcp.CallToolParams{Name: "sample__countdown", Arguments: map[string]any{"steps": 4, "delay_ms": 150}}
	params.SetProgressToken("agg-1")
	start = time.Now()
	res, err := s.CallTool(context.Background(), params)
	took := time.Since(start)
	if err != nil || res.IsError {
		t.Fatalf("countdown: %v %+v", err, res)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(arrivals) != 4 {
		t.Fatalf("progress notifications = %d, want 4", len(arrivals))
	}
	if arrivals[0] > took/2 {
		t.Errorf("first progress at %s of a %s call: the answer was buffered", arrivals[0], took)
	}
}

func TestAggregatedEndpointOtherMethods(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)
	_, body := rpc(t, h, u.reader, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if !strings.Contains(body, `"protocolVersion":"2025-06-18"`) || !strings.Contains(body, `"tools"`) {
		t.Errorf("initialize = %s", body)
	}
	_, body = rpc(t, h, u.reader, "/mcp", `{"jsonrpc":"2.0","id":2,"method":"resources/list"}`)
	if !strings.Contains(body, "-32601") {
		t.Errorf("resources/list = %s", body)
	}
	if resp, _ := rpc(t, h, u.reader, "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); resp.StatusCode != http.StatusAccepted {
		t.Errorf("notification = %d", resp.StatusCode)
	}
}

func TestAggregatedListSkipsAServerWithoutCredential(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)
	noPAT := h.token(t, "frank", "mcp-sample-destructive")
	if got := h.toolNames(t, noPAT, "/mcp"); len(got) != 0 {
		t.Errorf("tools of a server the user has not connected: %v", got)
	}
	if got := h.toolNames(t, u.reader, "/mcp"); len(got) != 1 {
		t.Errorf("hub-reader = %v", got)
	}
}

func TestAdministratorOverrideAndServerProposals(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)
	h.toolNames(t, u.erin, "/mcp/sample")

	classOf := func(token, name string) map[string]any {
		t.Helper()
		status, body := h.api(t, token, "GET", "/api/v1/servers/sample/tools", nil)
		if status != 200 {
			t.Fatalf("list tools = %d %v", status, body)
		}
		for _, it := range body["items"].([]any) {
			if m := it.(map[string]any); m["name"] == name {
				return m
			}
		}
		t.Fatalf("tool %s not listed", name)
		return nil
	}

	if status, _ := h.api(t, u.reader, "GET", "/api/v1/servers/sample/tools", nil); status != 403 {
		t.Errorf("a user read the tool table: %d", status)
	}
	if status, _ := h.api(t, u.reader, "PUT", "/api/v1/servers/sample/tools/greet/class", map[string]any{"class": "write"}); status != 403 {
		t.Errorf("a user set a class: %d", status)
	}
	if c := classOf(u.admin, "countdown"); c["class"] != "write" || c["proposedClass"] != "write" || c["overridden"] != false {
		t.Fatalf("countdown = %v", c)
	}

	if status, _ := h.api(t, u.admin, "PUT", "/api/v1/servers/sample/tools/countdown/class", map[string]any{"class": "bogus"}); status != 422 {
		t.Errorf("bad class = %d", status)
	}
	if status, _ := h.api(t, u.admin, "PUT", "/api/v1/servers/sample/tools/nothing/class", map[string]any{"class": "read"}); status != 404 {
		t.Errorf("unknown tool = %d", status)
	}
	if status, body := h.api(t, u.admin, "PUT", "/api/v1/servers/sample/tools/countdown/class", map[string]any{"class": "destructive"}); status != 200 || body["overridden"] != true {
		t.Fatalf("set class = %d %v", status, body)
	}
	if got := h.toolNames(t, u.writer, "/mcp/sample"); !slices.Equal(got, []string{"greet"}) {
		t.Errorf("after raising countdown hub-writer sees %v", got)
	}
	writer := h.session(t, u.writer, "/mcp/sample", nil)
	if _, isErr := callText(t, writer, "countdown", map[string]any{"steps": 1, "delay_ms": 0}); !isErr {
		t.Error("hub-writer called a tool the administrator raised")
	}

	// The server now claims the tool is read only; the override stays.
	cat := &access.Catalog{Store: h.st}
	if _, err := cat.Sync(context.Background(), "sample", []store.ToolSeen{{Name: "countdown", Annotations: json.RawMessage(`{"readOnlyHint":true}`)}}); err != nil {
		t.Fatal(err)
	}
	if c := classOf(u.admin, "countdown"); c["class"] != "destructive" || c["proposedClass"] != "read" || c["overridden"] != true || c["pending"] != false {
		t.Fatalf("countdown after annotation change = %v", c)
	}

	reader := h.session(t, u.reader, "/mcp/sample", nil)
	if status, body := h.api(t, u.admin, "DELETE", "/api/v1/servers/sample/tools/countdown/class", nil); status != 200 || body["class"] != "read" || body["overridden"] != false {
		t.Fatalf("clear override = %d %v", status, body)
	}
	if text, isErr := callText(t, reader, "countdown", map[string]any{"steps": 1, "delay_ms": 0}); isErr {
		t.Errorf("after accepting the proposal hub-reader is still refused: %s", text)
	}

	// A raise by the server applies at once.
	if _, err := cat.Sync(context.Background(), "sample", []store.ToolSeen{{Name: "greet", Annotations: json.RawMessage(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	if c := classOf(u.admin, "greet"); c["class"] != "destructive" || c["pending"] != false {
		t.Fatalf("greet after the raise = %v", c)
	}
	if _, isErr := callText(t, reader, "greet", map[string]any{"name": "x"}); !isErr {
		t.Error("hub-reader called greet after the server raised it")
	}
	// A lowering waits.
	if _, err := cat.Sync(context.Background(), "sample", []store.ToolSeen{{Name: "greet", Annotations: json.RawMessage(`{"readOnlyHint":true}`)}}); err != nil {
		t.Fatal(err)
	}
	if c := classOf(u.admin, "greet"); c["class"] != "destructive" || c["proposedClass"] != "read" || c["pending"] != true {
		t.Fatalf("greet after lowering = %v", c)
	}
	if _, isErr := callText(t, reader, "greet", map[string]any{"name": "x"}); !isErr {
		t.Error("a pending lowering already applied")
	}
	if status, _ := h.api(t, u.admin, "DELETE", "/api/v1/servers/sample/tools/greet/class", nil); status != 200 {
		t.Fatalf("accept lowering = %d", status)
	}
	if text, isErr := callText(t, reader, "greet", map[string]any{"name": "x"}); isErr {
		t.Errorf("accepted lowering did not apply: %s", text)
	}

	status, log := h.api(t, u.admin, "GET", "/api/v1/admin-log?limit=200", nil)
	if status != 200 {
		t.Fatalf("admin log = %d", status)
	}
	actions := map[string]int{}
	for _, it := range log["items"].([]any) {
		m := it.(map[string]any)
		if m["targetType"] == "tool" {
			actions[m["action"].(string)]++
		}
	}
	for action, n := range map[string]int{"tool.discovered": 3, "tool.class_set": 1, "tool.proposal_changed": 2, "tool.override_cleared": 1, "tool.class_raised": 1} {
		if actions[action] < n {
			t.Errorf("admin log has %d %s entries, want at least %d (all: %v)", actions[action], action, n, actions)
		}
	}
}

func TestToolsListFilterIgnoresHowTheIdIsWritten(t *testing.T) {
	h := newHub(t, sampleUpstream(), true)
	u := threeUsers(t, h)

	resp, _ := rpc(t, h, u.reader, "/mcp/sample", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`)
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("no session id")
	}
	post := func(body string) string {
		req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/mcp/sample", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+u.reader)
		req.Header.Set("Mcp-Session-Id", sid)
		req.Header.Set("Mcp-Protocol-Version", "2025-06-18")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		return buf.String()
	}
	post(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	for _, id := range []string{`1`, `1.0`, `1e0`, `"a"`} {
		out := post(`{"jsonrpc":"2.0","id":` + id + `,"method":"tools/list"}`)
		if !strings.Contains(out, `"greet"`) || strings.Contains(out, "countdown") || strings.Contains(out, "wipe") {
			t.Errorf("id %s: read user got %s", id, out)
		}
	}
}
