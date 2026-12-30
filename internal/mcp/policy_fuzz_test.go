package mcp

import (
	"encoding/json"
	"testing"
)

// plainFields decodes a JSON object the way most JSON libraries do: names are
// compared exactly and the last of two equal names wins.
func plainFields(raw []byte) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

func plainString(raw json.RawMessage) (string, bool) {
	var s string
	return s, json.Unmarshal(raw, &s) == nil
}

// The hub authorizes a request by its method and tool name, and the server
// acts on what its own JSON library reads. Whenever both read the message,
// they must read the same method and tool.
func FuzzDecodeMessage(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"greet","arguments":{"who":"x"}}}`,
		`{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{"cursor":"c"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","NAME":"wipe"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wipe"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}`,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call"} {"method":"x"}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		msg, err := decodeMessage(body)
		if err != nil {
			return
		}
		fields, ok := plainFields(body)
		if !ok {
			return
		}
		if raw, has := fields["method"]; has {
			if m, ok := plainString(raw); ok && m != msg.Method {
				t.Fatalf("hub reads method %q, a server reads %q", msg.Method, m)
			}
		} else if msg.Method != "" {
			t.Fatalf("hub reads method %q, a server reads none", msg.Method)
		}
		params, ok := plainFields(fields["params"])
		if !ok {
			return
		}
		if raw, has := params["name"]; has {
			if n, ok := plainString(raw); ok && n != msg.Name {
				t.Fatalf("hub reads tool %q, a server reads %q", msg.Name, n)
			}
		} else if msg.Name != "" {
			t.Fatalf("hub reads tool %q, a server reads none", msg.Name)
		}
	})
}
