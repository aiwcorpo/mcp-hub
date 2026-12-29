package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aiwcorpo/mcp-hub/internal/access"
)

// rpcMessage is the part of a JSON-RPC message that the hub decides on.
type rpcMessage struct {
	ID     json.RawMessage
	Method string
	// Params is the raw params object, Name and Arguments the fields of a tools/call.
	Params    json.RawMessage
	Name      string
	Arguments json.RawMessage
	// IsResponse marks a message without a method that carries a result or an error.
	IsResponse bool
}

func (m rpcMessage) isNotification() bool { return len(m.ID) == 0 }

// wantsProgress reports whether the request asks for progress notifications.
func (m rpcMessage) wantsProgress() bool {
	var p struct {
		Meta struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
	}
	return json.Unmarshal(m.Params, &p) == nil && len(p.Meta.ProgressToken) > 0
}

var errDuplicateKey = errors.New("duplicate key")

// objectFields splits a JSON object into its members. Two members whose names
// differ only in case are refused: Go decodes them into the same field while
// other JSON libraries keep one of them, and the hub must see the method and
// the tool name that the server will act on.
func objectFields(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	fields := map[string]json.RawMessage{}
	folded := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		if f := strings.ToLower(key); folded[f] {
			return nil, fmt.Errorf("%w %q", errDuplicateKey, key)
		} else {
			folded[f] = true
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		fields[key] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the JSON object")
	}
	return fields, nil
}

// decodeMessage reads one JSON-RPC message. A message that is neither a
// request, a notification nor a response is an error.
func decodeMessage(body []byte) (rpcMessage, error) {
	fields, err := objectFields(bytes.TrimSpace(body))
	if err != nil {
		return rpcMessage{}, err
	}
	var m rpcMessage
	m.ID = fields["id"]
	if raw, ok := fields["method"]; ok {
		if err := json.Unmarshal(raw, &m.Method); err != nil || m.Method == "" {
			return rpcMessage{}, errors.New("method must be a non-empty string")
		}
	} else {
		_, hasResult := fields["result"]
		_, hasError := fields["error"]
		if !hasResult && !hasError {
			return rpcMessage{}, errors.New("not a JSON-RPC request, notification or response")
		}
		m.IsResponse = true
	}
	if raw, ok := fields["params"]; ok && string(bytes.TrimSpace(raw)) != "null" {
		m.Params = raw
		params, err := objectFields(raw)
		if err != nil {
			return rpcMessage{}, fmt.Errorf("params: %w", err)
		}
		m.Arguments = params["arguments"]
		if raw, ok := params["name"]; ok {
			if err := json.Unmarshal(raw, &m.Name); err != nil {
				return rpcMessage{}, errors.New("params.name must be a string")
			}
		}
	}
	return m, nil
}

// denial is the refusal of a request by role.
type denial struct {
	text string
	// code is the JSON-RPC error code used when the request is not a tools/call.
	code int
}

const codeForbidden = -32003

// readMethodPrefixes are the families of requests that read from a server.
var readMethodPrefixes = []string{"resources/", "prompts/", "completion/", "logging/"}

// authorize decides whether a role may send msg to a server. class is the
// class of the tool for a tools/call. Resources and prompts need Read, and
// methods the hub does not know are refused because a server may act on them.
func (g *Gateway) authorize(ctx context.Context, serverID string, role access.Role, msg rpcMessage) (class access.Role, d *denial, err error) {
	switch {
	case msg.IsResponse, strings.HasPrefix(msg.Method, "notifications/"):
		return access.RoleNone, nil, nil
	case msg.Method == "initialize", msg.Method == "ping", msg.Method == "tools/list":
		return access.RoleNone, nil, nil
	case msg.Method == "tools/call":
		return g.authorizeCall(ctx, serverID, role, msg.Name)
	}
	for _, prefix := range readMethodPrefixes {
		if strings.HasPrefix(msg.Method, prefix) {
			if role.CanCall(access.RoleRead) {
				return access.RoleNone, nil, nil
			}
			return access.RoleNone, &denial{text: "the read role is required for " + msg.Method, code: codeForbidden}, nil
		}
	}
	return access.RoleNone, &denial{text: "method not allowed: " + msg.Method, code: codeForbidden}, nil
}

func (g *Gateway) authorizeCall(ctx context.Context, serverID string, role access.Role, tool string) (access.Role, *denial, error) {
	class, known, err := g.Catalog.ClassOf(ctx, serverID, tool)
	if err != nil {
		return access.RoleNone, nil, err
	}
	if role.CanCall(class) {
		return class, nil, nil
	}
	if !known {
		return class, &denial{text: fmt.Sprintf("Tool %q of server %s has not been listed through the hub yet, so it is treated as destructive. List the tools first.", tool, serverID), code: codeForbidden}, nil
	}
	return class, &denial{text: fmt.Sprintf("Tool %q of server %s is %s and needs the %s role. Your role is %s.", tool, serverID, class, class, role), code: codeForbidden}, nil
}
