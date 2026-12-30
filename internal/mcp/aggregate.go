package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	modelcontext "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/oauth"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/upstream"
)

const (
	// ToolSeparator joins the server id and the tool name on the aggregated
	// endpoint. Server ids cannot contain it, so the first occurrence splits.
	ToolSeparator = "__"

	maxListPages      = 20
	maxParallelLists  = 8
	codeMethodMissing = -32601
	codeInternal      = -32603

	// defaultListTimeout is long enough for a token refresh and a slow start of
	// a server, and shorter than the time AI clients wait for a list.
	defaultListTimeout = 15 * time.Second
)

// ServeAggregated serves /mcp: the tools of every server the caller may use,
// named <server>__<tool>. Only tools are merged; resources and prompts live on
// /mcp/<server>.
func (g *Gateway) ServeAggregated(w http.ResponseWriter, r *http.Request) {
	p, ok := g.authenticate(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	msg, ok := g.readMessage(w, r)
	if !ok {
		return
	}

	switch {
	case msg.IsResponse, msg.isNotification():
		w.WriteHeader(http.StatusAccepted)
	case msg.Method == "initialize":
		g.aggregateInitialize(w, msg)
	case msg.Method == "ping":
		writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
	case msg.Method == "tools/list":
		g.aggregateList(w, r, p, msg)
	case msg.Method == "tools/call":
		g.aggregateCall(w, r, p, msg)
	default:
		writeJSON(w, rpcError(msg.ID, codeMethodMissing, "the aggregated endpoint serves tools only, use /mcp/<server> for "+msg.Method))
	}
}

func (g *Gateway) aggregateInitialize(w http.ResponseWriter, msg rpcMessage) {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(msg.Params, &params)
	supported := modelcontext.SupportedProtocolVersions()
	version := supported[0]
	if slices.Contains(supported, params.ProtocolVersion) {
		version = params.ProtocolVersion
	}
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]string{"name": "mcp-hub", "version": g.Version},
		"instructions":    "Tools of every server you may use, named <server>__<tool>.",
	}})
}

// visibleServers are the servers the principal holds a role on, with the role.
func (g *Gateway) visibleServers(ctx context.Context, p *access.Principal) ([]store.Server, error) {
	all, err := g.Servers.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	var out []store.Server
	for _, s := range all {
		if p.RoleFor(s.ID) != access.RoleNone {
			out = append(out, s)
		}
	}
	return out, nil
}

func (g *Gateway) aggregateList(w http.ResponseWriter, r *http.Request, p *access.Principal, msg rpcMessage) {
	ctx := r.Context()
	servers, err := g.visibleServers(ctx, p)
	if err != nil {
		g.Log.Error("mcp: cannot list servers", "err", err)
		writeJSON(w, rpcError(msg.ID, codeInternal, "internal error"))
		return
	}

	type named struct {
		name string
		raw  json.RawMessage
	}
	results := make([][]named, len(servers))
	var wg sync.WaitGroup
	slots := make(chan struct{}, maxParallelLists)
	for i, srv := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			tools, err := g.listServerTools(ctx, p, srv)
			if err != nil {
				// One server that is down or not connected must not hide the rest.
				if !errors.Is(err, credentials.ErrNotConnected) {
					g.Log.Warn("mcp: tools of a server are missing from the aggregated list", "server", srv.ID, "err", err)
				}
				return
			}
			for _, raw := range tools {
				var fields map[string]json.RawMessage
				var name string
				if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(fields["name"], &name) != nil {
					continue
				}
				fields["name"], _ = json.Marshal(srv.ID + ToolSeparator + name)
				renamed, _ := json.Marshal(fields)
				results[i] = append(results[i], named{srv.ID + ToolSeparator + name, renamed})
			}
		}()
	}
	wg.Wait()

	var merged []named
	for _, rs := range results {
		merged = append(merged, rs...)
	}
	slices.SortFunc(merged, func(a, b named) int { return strings.Compare(a.name, b.name) })
	tools := make([]json.RawMessage, len(merged))
	for i, m := range merged {
		tools[i] = m.raw
	}
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"tools": tools}})
}

// listServerTools lists every page of a server's tools as the user, records
// them in the catalog and returns those the user's role may call. A server that
// accepts the request and never answers fails after listTimeout.
func (g *Gateway) listServerTools(ctx context.Context, p *access.Principal, srv store.Server) ([]json.RawMessage, error) {
	listCtx, cancel := context.WithTimeout(ctx, g.listTimeout)
	defer cancel()
	target, err := g.upstreamTarget(listCtx, p, srv)
	if err != nil {
		return nil, err
	}
	key := upstream.Key{User: p.Subject, Server: srv.ID}
	var all []json.RawMessage
	cursor := ""
	for range maxListPages {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := g.callUpstream(listCtx, p, srv, key, target, "tools/list", params, nil)
		if err != nil {
			g.afterCall(srv, target, err)
			return nil, err
		}
		var page struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor string            `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Tools...)
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	return g.syncAndFilter(ctx, srv.ID, p.RoleFor(srv.ID), all)
}

func (g *Gateway) aggregateCall(w http.ResponseWriter, r *http.Request, p *access.Principal, msg rpcMessage) {
	ctx := r.Context()
	serverID, tool, found := strings.Cut(msg.Name, ToolSeparator)
	if !found || serverID == "" || tool == "" {
		writeJSON(w, toolError(msg.ID, "Unknown tool "+msg.Name+". Names look like <server>__<tool>."))
		return
	}
	role := p.RoleFor(serverID)
	srv, err := g.Servers.GetServer(ctx, serverID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		g.Log.Error("mcp: server lookup failed", "server", serverID, "err", err)
		writeJSON(w, rpcError(msg.ID, codeInternal, "internal error"))
		return
	}
	if err != nil || role == access.RoleNone {
		writeJSON(w, toolError(msg.ID, "Unknown tool "+msg.Name+"."))
		return
	}

	_, known, err := g.Catalog.ClassOf(ctx, serverID, tool)
	if err == nil && !known {
		// The first call may come before anyone listed the tools.
		_, _ = g.listServerTools(ctx, p, srv)
	}
	mine := rpcMessage{ID: msg.ID, Method: msg.Method, Name: tool, Arguments: msg.Arguments}
	class, denied, err := g.authorize(ctx, serverID, role, mine)
	if err != nil {
		g.Log.Error("mcp: cannot check the tool class", "server", serverID, "err", err)
		writeJSON(w, rpcError(msg.ID, codeInternal, "internal error"))
		return
	}
	if denied != nil {
		g.writeDenied(w, msg, denied)
		g.recordCall(r, p, serverID, mine, class, "denied", 0)
		return
	}

	params := map[string]json.RawMessage{}
	_ = json.Unmarshal(msg.Params, &params)
	params["name"], _ = json.Marshal(tool)

	target, err := g.upstreamTarget(ctx, p, srv)
	switch {
	case errors.Is(err, credentials.ErrNotConnected):
		writeJSON(w, toolError(msg.ID, "You have not connected your account for server "+serverID+". Connect it in the portal: "+g.PublicURL+"/connections/"+serverID))
		g.recordCall(r, p, serverID, mine, class, "not_connected", 0)
		return
	case errors.Is(err, oauth.ErrRefreshFailed):
		g.Log.Warn("mcp: cannot refresh the OAuth token", "server", serverID, "err", err)
		writeJSON(w, toolError(msg.ID, "Your connection to server "+serverID+" could not be renewed right now. Try again in a moment, or connect your account again in the portal: "+g.PublicURL+"/connections/"+serverID))
		g.recordCall(r, p, serverID, mine, class, "refresh_failed", 0)
		return
	case isIntermediaryFailure(err):
		g.Log.Warn("mcp: no token from the intermediary", "server", serverID, "err", err)
		writeJSON(w, toolError(msg.ID, "Server "+serverID+" is unavailable: its intermediary did not issue an access token."))
		g.recordCall(r, p, serverID, mine, class, "intermediary_unavailable", 0)
		return
	case err != nil:
		g.Log.Error("mcp: cannot read credential", "server", serverID, "err", err)
		writeJSON(w, toolError(msg.ID, "The credential store is unavailable."))
		return
	}

	out := newReplyWriter(w, msg.wantsProgress() && strings.Contains(r.Header.Get("Accept"), "text/event-stream"))
	start := time.Now()
	result, err := g.callUpstream(ctx, p, srv, upstream.Key{User: p.Subject, Server: serverID}, target, "tools/call", params, out.notify)
	took := time.Since(start)
	g.afterCall(srv, target, err)

	var rpcErr *upstream.RPCError
	switch {
	case err == nil:
		out.finish(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
		g.recordCall(r, p, serverID, mine, class, "ok", took)
	case errors.As(err, &rpcErr):
		out.finish(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "error": rpcErr})
		g.recordCall(r, p, serverID, mine, class, "error", took)
	case errors.Is(err, upstream.ErrRefused):
		out.finish(toolError(msg.ID, "Server "+serverID+" refused your credentials. Check or replace your token in the portal: "+g.PublicURL+"/connections/"+serverID))
		g.recordCall(r, p, serverID, mine, class, "refused", took)
	default:
		if ctx.Err() == nil {
			g.Log.Warn("mcp: upstream call failed", "server", serverID, "request_id", r.Header.Get("X-Request-Id"), "err", err)
		}
		out.finish(toolError(msg.ID, "Server "+serverID+" is unavailable."))
		g.recordCall(r, p, serverID, mine, class, "unavailable", took)
	}
}

// callUpstream sends one request as the user. A 401 on a server of kind oauth
// leads to one refresh of the user's token and one retry.
func (g *Gateway) callUpstream(ctx context.Context, p *access.Principal, srv store.Server, key upstream.Key, target upstream.Target, method string, params any, notify func(json.RawMessage)) (json.RawMessage, error) {
	res, err := g.client.Call(ctx, key, target, method, params, notify)
	if err != nil && srv.CredentialKind == store.KindOAuth && upstream.Unauthorized(err) {
		if next, ok := g.refreshedTarget(ctx, p, srv, target); ok {
			return g.client.Call(ctx, key, next, method, params, notify)
		}
	}
	return res, err
}

// afterCall drops the cached intermediary token when the intermediary
// answered 401 to it.
func (g *Gateway) afterCall(srv store.Server, sent upstream.Target, err error) {
	if err != nil && upstream.Unauthorized(err) {
		g.dropIntermediaryToken(srv.ID, srv.Intermediary.Enabled(), sent)
	}
}

// replyWriter answers with one JSON body, or with an event stream when the
// client asked for progress and the server sends some.
type replyWriter struct {
	w       http.ResponseWriter
	stream  bool
	started bool
}

func newReplyWriter(w http.ResponseWriter, stream bool) *replyWriter {
	return &replyWriter{w: w, stream: stream}
}

func (o *replyWriter) start() {
	if o.started {
		return
	}
	o.started = true
	o.w.Header().Set("Content-Type", "text/event-stream")
	o.w.Header().Set("Cache-Control", "no-cache")
	o.w.WriteHeader(http.StatusOK)
}

func (o *replyWriter) event(data []byte) {
	_, _ = o.w.Write([]byte("event: message\ndata: "))
	_, _ = o.w.Write(data)
	_, _ = o.w.Write([]byte("\n\n"))
	_ = http.NewResponseController(o.w).Flush()
}

func (o *replyWriter) notify(raw json.RawMessage) {
	if !o.stream {
		return
	}
	o.start()
	o.event(raw)
}

func (o *replyWriter) finish(v any) {
	if !o.started {
		writeJSON(o.w, v)
		return
	}
	data, _ := json.Marshal(v)
	o.event(data)
}
