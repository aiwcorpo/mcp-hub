package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
)

func TestDecodeMessage(t *testing.T) {
	good := []struct {
		name, body, method, tool string
		response                 bool
	}{
		{"request", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, "tools/list", "", false},
		{"call", `{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"greet","arguments":{"x":1}}}`, "tools/call", "greet", false},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, "notifications/initialized", "", false},
		{"null params", `{"jsonrpc":"2.0","id":1,"method":"ping","params":null}`, "ping", "", false},
		{"client response", `{"jsonrpc":"2.0","id":9,"result":{}}`, "", "", true},
		{"client error response", `{"jsonrpc":"2.0","id":9,"error":{"code":-1,"message":"no"}}`, "", "", true},
		{"escaped key is the same key", `{"id":1,"method":"ping"}`, "ping", "", false},
	}
	for _, c := range good {
		m, err := decodeMessage([]byte(c.body))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if m.Method != c.method || m.Name != c.tool || m.IsResponse != c.response {
			t.Errorf("%s: %+v", c.name, m)
		}
	}

	bad := map[string]string{
		"empty":                  ``,
		"not an object":          `"tools/call"`,
		"array":                  `[]`,
		"no method no result":    `{"jsonrpc":"2.0","id":1}`,
		"wrong case alone":       `{"jsonrpc":"2.0","id":1,"Method":"tools/call"}`,
		"method not a string":    `{"id":1,"method":5}`,
		"empty method":           `{"id":1,"method":""}`,
		"duplicate method":       `{"id":1,"method":"tools/call","method":"tools/list"}`,
		"case variant method":    `{"id":1,"method":"tools/call","Method":"tools/list"}`,
		"duplicate name":         `{"id":1,"method":"tools/call","params":{"name":"greet","name":"wipe"}}`,
		"case variant name":      `{"id":1,"method":"tools/call","params":{"name":"greet","NAME":"wipe"}}`,
		"name not a string":      `{"id":1,"method":"tools/call","params":{"name":["wipe"]}}`,
		"params not an object":   `{"id":1,"method":"tools/call","params":["wipe"]}`,
		"trailing data":          `{"id":1,"method":"ping"} {"id":2,"method":"ping"}`,
		"truncated":              `{"id":1,"method":"ping"`,
		"duplicate through case": `{"id":1,"ID":2,"method":"ping"}`,
	}
	for name, body := range bad {
		if m, err := decodeMessage([]byte(body)); err == nil {
			t.Errorf("%s accepted: %+v", name, m)
		}
	}
}

func gatewayWithTools(t *testing.T) *Gateway {
	t.Helper()
	st := memory.New()
	if _, err := st.CreateServer(context.Background(), store.Server{ID: "sample", DisplayName: "S", URL: "http://x", CredentialKind: store.KindNone}, store.AdminEntry{}); err != nil {
		t.Fatal(err)
	}
	cat := &access.Catalog{Store: st}
	_, err := cat.Sync(context.Background(), "sample", []store.ToolSeen{
		{Name: "get", Annotations: json.RawMessage(`{"readOnlyHint":true}`)},
		{Name: "put", Annotations: json.RawMessage(`{"destructiveHint":false}`)},
		{Name: "drop"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Gateway{Catalog: cat}
}

func TestAuthorizeByRole(t *testing.T) {
	g := gatewayWithTools(t)
	call := func(tool string) rpcMessage {
		return rpcMessage{ID: json.RawMessage(`1`), Method: "tools/call", Name: tool}
	}
	req := func(method string) rpcMessage { return rpcMessage{ID: json.RawMessage(`1`), Method: method} }

	type row struct {
		role  access.Role
		msg   rpcMessage
		allow bool
	}
	rows := []row{
		{access.RoleRead, call("get"), true},
		{access.RoleRead, call("put"), false},
		{access.RoleRead, call("drop"), false},
		{access.RoleWrite, call("get"), true},
		{access.RoleWrite, call("put"), true},
		{access.RoleWrite, call("drop"), false},
		{access.RoleDestructive, call("get"), true},
		{access.RoleDestructive, call("put"), true},
		{access.RoleDestructive, call("drop"), true},
		// A tool the hub never saw is destructive.
		{access.RoleWrite, call("unlisted"), false},
		{access.RoleDestructive, call("unlisted"), true},
		{access.RoleNone, call("get"), false},

		{access.RoleRead, req("initialize"), true},
		{access.RoleRead, req("ping"), true},
		{access.RoleRead, req("tools/list"), true},
		{access.RoleRead, req("resources/list"), true},
		{access.RoleRead, req("resources/read"), true},
		{access.RoleRead, req("resources/templates/list"), true},
		{access.RoleRead, req("prompts/get"), true},
		{access.RoleRead, req("completion/complete"), true},
		{access.RoleNone, req("resources/read"), false},
		{access.RoleNone, req("prompts/list"), false},
		{access.RoleRead, rpcMessage{Method: "notifications/initialized"}, true},
		{access.RoleRead, rpcMessage{ID: json.RawMessage(`3`), IsResponse: true}, true},
		{access.RoleDestructive, req("tasks/cancel"), false},
		{access.RoleDestructive, req("something/new"), false},
	}
	for _, r := range rows {
		class, d, err := g.authorize(context.Background(), "sample", r.role, r.msg)
		if err != nil {
			t.Fatal(err)
		}
		if (d == nil) != r.allow {
			t.Errorf("role %v, %s %s: allowed = %v, want %v (denial %+v)", r.role, r.msg.Method, r.msg.Name, d == nil, r.allow, d)
		}
		if r.msg.Method == "tools/call" && r.msg.Name == "put" && class != access.RoleWrite {
			t.Errorf("class of put = %v", class)
		}
	}
}

func TestRewriteEventsFiltersOnlyTheAnswer(t *testing.T) {
	stream := "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\r\n\r\n" +
		"id: 7\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"tools\":[{\"name\":\"a\"},{\"name\":\"b\"}]}}\n\n"
	keepA := func(tools []json.RawMessage) ([]json.RawMessage, error) { return tools[:1], nil }
	out, err := rewriteEvents([]byte(stream), func(data []byte) ([]byte, error) {
		out, _, err := rewriteListMessage(data, keepA)
		return out, err
	})
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	if !strings.Contains(got, `"method":"notifications/message"`) || !strings.Contains(got, "id: 7\nevent: message\n") {
		t.Errorf("other events changed: %q", got)
	}
	if strings.Contains(got, `"name":"b"`) || !strings.Contains(got, `"name":"a"`) {
		t.Errorf("tools not filtered: %q", got)
	}
	if !strings.HasSuffix(got, "\n\n") {
		t.Errorf("stream does not end with a blank line: %q", got)
	}
}

func TestRewriteListMessageLeavesOtherMessagesAlone(t *testing.T) {
	never := func([]json.RawMessage) ([]json.RawMessage, error) {
		t.Fatal("filter called")
		return nil, nil
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":4,"error":{"code":-1,"message":"x"}}`,
		`{"jsonrpc":"2.0","id":4,"result":{}}`,
		`not json`,
	} {
		out, _, err := rewriteListMessage([]byte(body), never)
		if err != nil || string(out) != body {
			t.Errorf("%s -> %s, %v", body, out, err)
		}
	}
}

func TestRewriteListMessageKeepsEmptyListAnArray(t *testing.T) {
	none := func([]json.RawMessage) ([]json.RawMessage, error) { return []json.RawMessage{}, nil }
	out, _, err := rewriteListMessage([]byte(`{"jsonrpc":"2.0","id":4,"result":{"tools":[{"name":"a"}],"nextCursor":"c"}}`), none)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"tools":[]`) || !strings.Contains(string(out), `"nextCursor":"c"`) {
		t.Fatalf("%s", out)
	}
}
