package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

// maxListBytes bounds a tools/list answer that the hub buffers to filter it.
const maxListBytes = 16 << 20

// syncAndFilter records the tools a server listed and returns, in order, the
// ones a role may call. A tool without a usable name is dropped.
func (g *Gateway) syncAndFilter(ctx context.Context, serverID string, role access.Role, tools []json.RawMessage) ([]json.RawMessage, error) {
	type listed struct {
		raw  json.RawMessage
		name string
	}
	var kept []listed
	var seen []store.ToolSeen
	for _, raw := range tools {
		t, ok := access.ParseListedTool(raw)
		if !ok {
			continue
		}
		kept = append(kept, listed{raw, t.Name})
		seen = append(seen, t)
	}
	rows, err := g.Catalog.Sync(ctx, serverID, seen)
	if err != nil {
		return nil, err
	}
	classes := make(map[string]access.Role, len(rows))
	for _, r := range rows {
		classes[r.Name] = access.ParseClass(r.Class)
	}
	out := make([]json.RawMessage, 0, len(kept))
	for _, k := range kept {
		if role.CanCall(classes[k.name]) {
			out = append(out, k.raw)
		}
	}
	return out, nil
}

// filterToolsList replaces the body of a tools/list answer by the tools the
// caller's role may call.
func (g *Gateway) filterToolsList(resp *http.Response, up proxied) error {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	if len(body) > maxListBytes {
		return errors.New("tools/list answer is too large")
	}
	ctx := resp.Request.Context()
	handled := false
	rewrite := func(data []byte) ([]byte, error) {
		out, ok, err := rewriteListMessage(data, func(tools []json.RawMessage) ([]json.RawMessage, error) {
			return g.syncAndFilter(ctx, up.serverID, up.role, tools)
		})
		handled = handled || ok
		return out, err
	}
	mediaType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	if strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream") {
		body, err = rewriteEvents(body, rewrite)
	} else {
		body, err = rewrite(body)
	}
	if err != nil {
		return err
	}
	if !handled {
		return errors.New("tools/list answer has no tools to filter")
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Content-Encoding")
	return nil
}

// rewriteListMessage applies fn to the tools of a message that carries a
// tools result, whatever its id: the client chooses how its id is written and
// the server may normalize it, so ids cannot be matched. ok is true when the
// message was rewritten or is an error answer, which has nothing to filter.
func rewriteListMessage(data []byte, fn func([]json.RawMessage) ([]json.RawMessage, error)) (out []byte, ok bool, err error) {
	var msg map[string]json.RawMessage
	if json.Unmarshal(data, &msg) != nil {
		return data, false, nil
	}
	if len(msg["error"]) > 0 {
		return data, true, nil
	}
	var result map[string]json.RawMessage
	if len(msg["result"]) == 0 || json.Unmarshal(msg["result"], &result) != nil || len(result["tools"]) == 0 {
		return data, false, nil
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(result["tools"], &tools); err != nil {
		return nil, false, fmt.Errorf("tools/list result: %w", err)
	}
	allowed, err := fn(tools)
	if err != nil {
		return nil, false, err
	}
	if result["tools"], err = json.Marshal(allowed); err != nil {
		return nil, false, err
	}
	if msg["result"], err = json.Marshal(result); err != nil {
		return nil, false, err
	}
	out, err = json.Marshal(msg)
	return out, err == nil, err
}

// rewriteEvents applies fn to the data of every event of a text/event-stream
// body and writes the stream back with one data line per event.
func rewriteEvents(body []byte, fn func([]byte) ([]byte, error)) ([]byte, error) {
	var out bytes.Buffer
	var other []string
	var data []string
	flush := func() error {
		if len(other) == 0 && len(data) == 0 {
			return nil
		}
		for _, l := range other {
			out.WriteString(l + "\n")
		}
		if len(data) > 0 {
			rewritten, err := fn([]byte(strings.Join(data, "\n")))
			if err != nil {
				return err
			}
			for _, l := range strings.Split(string(rewritten), "\n") {
				out.WriteString("data: " + l + "\n")
			}
		}
		out.WriteString("\n")
		other, data = nil, nil
		return nil
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch rest, isData := strings.CutPrefix(line, "data:"); {
		case line == "":
			if err := flush(); err != nil {
				return nil, err
			}
		case isData:
			data = append(data, strings.TrimPrefix(rest, " "))
		default:
			other = append(other, line)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
