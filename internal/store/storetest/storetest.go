// Package storetest holds the behaviour every store.Store must show. It runs
// against the in-memory store always and against Postgres when
// MCP_HUB_TEST_DATABASE_URL is set.
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

// Run executes the contract against fresh stores returned by newStore.
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Run("servers", func(t *testing.T) { servers(t, newStore(t)) })
	t.Run("oauth servers", func(t *testing.T) { oauthServers(t, newStore(t)) })
	t.Run("credentials", func(t *testing.T) { credentials(t, newStore(t)) })
	t.Run("tools", func(t *testing.T) { tools(t, newStore(t)) })
	t.Run("logs", func(t *testing.T) { logs(t, newStore(t)) })
	t.Run("sessions and users", func(t *testing.T) { sessions(t, newStore(t)) })
}

var actor = store.AdminEntry{ActorSub: "u-1", ActorName: "hub-admin", TargetType: "server"}

func audit(action, target string) store.AdminEntry {
	e := actor
	e.Action, e.TargetID = action, target
	e.Detail = map[string]any{"k": "v"}
	return e
}

func oauthServers(t *testing.T, s store.Store) {
	ctx := context.Background()
	in := store.Server{
		ID: "oauth-srv", DisplayName: "OAuth", URL: "https://x.test/mcp", CredentialKind: store.KindOAuth, CreatedBy: "u-1",
		OAuth: store.OAuth{AuthorizationURL: "https://as.test/authorize", TokenURL: "https://as.test/token", ClientID: "hub", Scope: "mcp.read", Resource: "https://x.test/mcp", Issuer: "https://as.test", IssParameterSupported: true},
	}
	got, err := s.CreateServer(ctx, in, audit("server.create", in.ID))
	if err != nil {
		t.Fatal(err)
	}
	if got.OAuth != in.OAuth || !got.OAuth.Enabled() {
		t.Fatalf("created oauth = %+v", got.OAuth)
	}
	in.OAuth.Scope = ""
	if upd, err := s.UpdateServer(ctx, in, audit("server.update", in.ID)); err != nil || upd.OAuth != in.OAuth {
		t.Fatalf("updated oauth = %+v, %v", upd.OAuth, err)
	}
	if err := s.PutCredentialRef(ctx, store.CredentialRef{UserSub: "u-2", ServerID: in.ID, Kind: store.KindOAuth, VaultPath: "oauth/oauth-srv/x"}); err != nil {
		t.Fatal(err)
	}
	if ref, err := s.GetCredentialRef(ctx, "u-2", in.ID); err != nil || ref.Kind != store.KindOAuth {
		t.Fatalf("ref = %+v, %v", ref, err)
	}
}

func servers(t *testing.T, s store.Store) {
	ctx := context.Background()
	in := store.Server{ID: "sample", DisplayName: "Sample", URL: "https://x.test/mcp", CredentialKind: store.KindPAT, CreatedBy: "u-1"}

	got, err := s.CreateServer(ctx, in, audit("server.create", "sample"))
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "sample" || got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Fatalf("created = %+v", got)
	}
	if _, err := s.CreateServer(ctx, in, audit("server.create", "sample")); !errors.Is(err, store.ErrExists) {
		t.Fatalf("duplicate create err = %v", err)
	}

	in.DisplayName = "Renamed"
	in.CredentialKind = store.KindNone
	in.Intermediary = store.Intermediary{TokenURL: "https://idp.test/token", ClientID: "hub", Scope: "mcp", Audience: "kong"}
	upd, err := s.UpdateServer(ctx, in, audit("server.update", "sample"))
	if err != nil {
		t.Fatal(err)
	}
	if upd.DisplayName != "Renamed" || upd.CredentialKind != store.KindNone || upd.CreatedBy != "u-1" || upd.Intermediary != in.Intermediary {
		t.Fatalf("updated = %+v", upd)
	}
	if again, err := s.GetServer(ctx, "sample"); err != nil || again.Intermediary != in.Intermediary || !again.Intermediary.Enabled() {
		t.Fatalf("stored intermediary = %+v, %v", again.Intermediary, err)
	}
	in.Intermediary = store.Intermediary{}
	if upd, err = s.UpdateServer(ctx, in, audit("server.update", "sample")); err != nil || upd.Intermediary.Enabled() {
		t.Fatalf("intermediary not removed: %+v, %v", upd.Intermediary, err)
	}
	if _, err := s.UpdateServer(ctx, store.Server{ID: "absent", DisplayName: "x", URL: "https://x", CredentialKind: store.KindPAT}, audit("server.update", "absent")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update absent err = %v", err)
	}

	if _, err := s.CreateServer(ctx, store.Server{ID: "alpha", DisplayName: "A", URL: "https://a.test", CredentialKind: store.KindPAT, CreatedBy: "u-1"}, audit("server.create", "alpha")); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListServers(ctx)
	if err != nil || len(list) != 2 || list[0].ID != "alpha" || list[1].ID != "sample" {
		t.Fatalf("list = %+v, %v", list, err)
	}

	if err := s.PutCredentialRef(ctx, store.CredentialRef{UserSub: "u-2", ServerID: "sample", Kind: "pat", VaultPath: "pat/sample/x"}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteServer(ctx, "sample", audit("server.delete", "sample")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteServer(ctx, "sample", audit("server.delete", "sample")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete err = %v", err)
	}
	if _, err := s.GetCredentialRef(ctx, "u-2", "sample"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("credential ref survived server delete: %v", err)
	}

	entries, err := s.ListAdmin(ctx, 0, 0)
	if err != nil || len(entries) != 5 {
		t.Fatalf("admin log = %d entries, %v", len(entries), err)
	}
	if entries[0].Action != "server.delete" || entries[0].Detail["k"] != "v" {
		t.Fatalf("newest admin entry = %+v", entries[0])
	}
	older, err := s.ListAdmin(ctx, entries[0].ID, 0)
	if err != nil || len(older) != 4 {
		t.Fatalf("paged admin log = %d entries, %v", len(older), err)
	}
}

func credentials(t *testing.T, s store.Store) {
	ctx := context.Background()
	for _, id := range []string{"one", "two"} {
		if _, err := s.CreateServer(ctx, store.Server{ID: id, DisplayName: id, URL: "https://x.test", CredentialKind: store.KindPAT, CreatedBy: "u"}, audit("server.create", id)); err != nil {
			t.Fatal(err)
		}
	}
	ref := store.CredentialRef{UserSub: "u-1", ServerID: "one", Kind: "pat", VaultPath: "pat/one/a"}
	if err := s.PutCredentialRef(ctx, ref); err != nil {
		t.Fatal(err)
	}
	first, err := s.GetCredentialRef(ctx, "u-1", "one")
	if err != nil {
		t.Fatal(err)
	}
	ref.VaultPath = "pat/one/b"
	if err := s.PutCredentialRef(ctx, ref); err != nil {
		t.Fatal(err)
	}
	second, _ := s.GetCredentialRef(ctx, "u-1", "one")
	if second.VaultPath != "pat/one/b" || !second.CreatedAt.Equal(first.CreatedAt) || second.UpdatedAt.Before(first.UpdatedAt) {
		t.Fatalf("upsert: first %+v second %+v", first, second)
	}
	if err := s.PutCredentialRef(ctx, store.CredentialRef{UserSub: "u-1", ServerID: "ghost", Kind: "pat", VaultPath: "p"}); err == nil {
		t.Fatal("reference to an unknown server was accepted")
	}

	_ = s.PutCredentialRef(ctx, store.CredentialRef{UserSub: "u-2", ServerID: "one", Kind: "pat", VaultPath: "p2"})
	_ = s.PutCredentialRef(ctx, store.CredentialRef{UserSub: "u-1", ServerID: "two", Kind: "pat", VaultPath: "p3"})

	mine, _ := s.ListUserCredentialRefs(ctx, "u-1")
	if len(mine) != 2 || mine[0].ServerID != "one" || mine[1].ServerID != "two" {
		t.Fatalf("user refs = %+v", mine)
	}
	onServer, _ := s.ListServerCredentialRefs(ctx, "one")
	if len(onServer) != 2 {
		t.Fatalf("server refs = %+v", onServer)
	}

	if err := s.DeleteCredentialRef(ctx, "u-2", "one"); err != nil {
		t.Fatal(err)
	}
	stale := second.UpdatedAt.Add(-time.Second)
	if gone, err := s.DeleteCredentialRefAt(ctx, "u-1", "one", stale); err != nil || gone {
		t.Fatalf("delete at a stale UpdatedAt = %v, %v", gone, err)
	}
	cur, err := s.GetCredentialRef(ctx, "u-1", "one")
	if err != nil {
		t.Fatal(err)
	}
	if gone, err := s.DeleteCredentialRefAt(ctx, "u-1", "one", cur.UpdatedAt); err != nil || !gone {
		t.Fatalf("delete at the current UpdatedAt = %v, %v", gone, err)
	}
	if err := s.DeleteServerCredentialRefs(ctx, "one"); err != nil {
		t.Fatal(err)
	}
	if rest, _ := s.ListServerCredentialRefs(ctx, "one"); len(rest) != 0 {
		t.Fatalf("refs left: %+v", rest)
	}
	if rest, _ := s.ListUserCredentialRefs(ctx, "u-1"); len(rest) != 1 {
		t.Fatalf("other server's ref was removed: %+v", rest)
	}
}

func logs(t *testing.T, s store.Store) {
	ctx := context.Background()
	old := time.Now().Add(-48 * time.Hour)
	calls := []store.Call{
		{At: old, UserSub: "u-1", ServerID: "a", Tool: "t1", Status: "ok", DurationMS: 5},
		{UserSub: "u-1", ServerID: "a", Tool: "t2", Class: "read", Status: "ok", DurationMS: 7, RequestID: "r1", ArgsSHA256: "abc"},
		{UserSub: "u-2", ServerID: "b", Tool: "t3", Status: "error", DurationMS: 9},
	}
	for _, c := range calls {
		if err := s.AppendCall(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.ListCalls(ctx, store.CallFilter{})
	if err != nil || len(all) != 3 || all[0].Tool != "t3" {
		t.Fatalf("calls = %+v, %v", all, err)
	}
	byServer, _ := s.ListCalls(ctx, store.CallFilter{ServerID: "a"})
	byUser, _ := s.ListCalls(ctx, store.CallFilter{UserSub: "u-2"})
	if len(byServer) != 2 || len(byUser) != 1 {
		t.Fatalf("filters: server %d, user %d", len(byServer), len(byUser))
	}
	page, _ := s.ListCalls(ctx, store.CallFilter{BeforeID: all[0].ID, Limit: 1})
	if len(page) != 1 || page[0].Tool != "t2" || page[0].RequestID != "r1" || page[0].ArgsSHA256 != "abc" {
		t.Fatalf("page = %+v", page)
	}

	if err := s.AppendAdmin(ctx, store.AdminEntry{At: old, ActorSub: "u", Action: "x", TargetType: "server", TargetID: "a"}); err != nil {
		t.Fatal(err)
	}
	n, err := s.PurgeLogs(ctx, time.Now().Add(-24*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("purged %d, %v", n, err)
	}
	if left, _ := s.ListCalls(ctx, store.CallFilter{}); len(left) != 2 {
		t.Fatalf("calls left = %d", len(left))
	}
}

func sessions(t *testing.T, s store.Store) {
	ctx := context.Background()
	if _, err := s.GetLocalUserHash(ctx, "admin"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing user err = %v", err)
	}
	_ = s.SetLocalUser(ctx, "admin", "h1")
	_ = s.SetLocalUser(ctx, "admin", "h2")
	if h, err := s.GetLocalUserHash(ctx, "admin"); err != nil || h != "h2" {
		t.Fatalf("hash = %q, %v", h, err)
	}

	now := time.Now()
	live := store.Session{IDHash: "live", Subject: "u-1", Name: "Hub Admin", Email: "a@x.test", Groups: []string{"mcp-admin"}, CSRFToken: "c", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	dead := store.Session{IDHash: "dead", Subject: "u-2", CSRFToken: "c", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)}
	for _, x := range []store.Session{live, dead} {
		if err := s.CreateSession(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.GetSession(ctx, "live")
	if err != nil || got.Subject != "u-1" || len(got.Groups) != 1 || got.Groups[0] != "mcp-admin" || got.Local {
		t.Fatalf("session = %+v, %v", got, err)
	}
	if n, _ := s.PurgeSessions(ctx, now); n != 1 {
		t.Fatalf("purged %d sessions", n)
	}
	if _, err := s.GetSession(ctx, "dead"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired session still there: %v", err)
	}
	if err := s.DeleteSession(ctx, "live"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, "live"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted session still there: %v", err)
	}
}

// decideByAnnotations is a minimal ToolDecider: a new tool is destructive
// unless annotated, and an existing tool keeps its class.
func decideByAnnotations(cur *store.Tool, seen store.ToolSeen) (store.Tool, []store.AdminEntry) {
	entry := store.AdminEntry{ActorSub: "system", Action: "tool.seen", TargetType: "tool", TargetID: "one/" + seen.Name}
	if cur == nil {
		class := store.ClassDestructive
		if string(seen.Annotations) == `{"readOnlyHint":true}` {
			class = store.ClassRead
		}
		return store.Tool{ServerID: "one", Name: seen.Name, Description: seen.Description, Annotations: seen.Annotations,
			ProposedClass: class, Class: class, FirstSeen: time.Now(), LastSeen: time.Now()}, []store.AdminEntry{entry}
	}
	t := *cur
	t.Description, t.LastSeen = seen.Description, time.Now()
	return t, nil
}

func tools(t *testing.T, s store.Store) {
	ctx := context.Background()
	if _, err := s.CreateServer(ctx, store.Server{ID: "one", DisplayName: "One", URL: "https://x.test", CredentialKind: store.KindPAT, CreatedBy: "u"}, audit("server.create", "one")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SyncTools(ctx, "ghost", []store.ToolSeen{{Name: "a"}}, decideByAnnotations); err == nil {
		t.Fatal("tools of an unknown server were stored")
	}
	if _, err := s.GetTool(ctx, "one", "a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing tool err = %v", err)
	}

	seen := []store.ToolSeen{
		{Name: "b", Description: "first b", Annotations: json.RawMessage(`{"readOnlyHint":true}`)},
		{Name: "a", Annotations: json.RawMessage(`{}`)},
		{Name: "b", Description: "last b", Annotations: json.RawMessage(`{"readOnlyHint":true}`)},
	}
	rows, entries, err := s.SyncTools(ctx, "one", seen, decideByAnnotations)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Name != "a" || rows[1].Name != "b" || len(entries) != 2 {
		t.Fatalf("rows = %+v entries = %+v", rows, entries)
	}
	if rows[1].Class != store.ClassRead || rows[1].Description != "last b" || rows[0].Class != store.ClassDestructive {
		t.Fatalf("rows = %+v", rows)
	}

	list, err := s.ListTools(ctx, "one")
	if err != nil || len(list) != 2 || list[0].Name != "a" || list[1].Name != "b" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	got, err := s.GetTool(ctx, "one", "b")
	if err != nil || got.Class != store.ClassRead || string(got.Annotations) != `{"readOnlyHint":true}` || got.FirstSeen.IsZero() {
		t.Fatalf("get = %+v, %v", got, err)
	}

	_, entries, err = s.SyncTools(ctx, "one", seen[:1], decideByAnnotations)
	if err != nil || len(entries) != 0 {
		t.Fatalf("second sync: entries = %+v, %v", entries, err)
	}

	change := func(action string) store.ToolChange {
		return func(before, after store.Tool) store.AdminEntry {
			e := audit(action, "one/"+after.Name)
			e.TargetType = "tool"
			e.Detail = map[string]any{"from": before.Class, "to": after.Class}
			return e
		}
	}
	set, err := s.SetToolClass(ctx, "one", "b", store.ClassDestructive, change("tool.class_set"))
	if err != nil || set.Class != store.ClassDestructive || !set.Overridden || set.ProposedClass != store.ClassRead {
		t.Fatalf("set = %+v, %v", set, err)
	}
	cleared, err := s.ClearToolOverride(ctx, "one", "b", change("tool.override_cleared"))
	if err != nil || cleared.Class != store.ClassRead || cleared.Overridden {
		t.Fatalf("cleared = %+v, %v", cleared, err)
	}
	if _, err := s.SetToolClass(ctx, "one", "missing", store.ClassRead, change("tool.class_set")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("set on a missing tool err = %v", err)
	}
	if _, err := s.ClearToolOverride(ctx, "one", "missing", change("x")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("clear on a missing tool err = %v", err)
	}

	log, _ := s.ListAdmin(ctx, 0, 0)
	var actions []string
	for _, e := range log {
		if e.TargetType == "tool" {
			actions = append(actions, e.Action)
		}
	}
	if len(actions) != 4 || actions[0] != "tool.override_cleared" || actions[1] != "tool.class_set" {
		t.Fatalf("tool entries in the admin log, newest first: %v", actions)
	}

	if err := s.DeleteServer(ctx, "one", audit("server.delete", "one")); err != nil {
		t.Fatal(err)
	}
	if rest, _ := s.ListTools(ctx, "one"); len(rest) != 0 {
		t.Fatalf("tools survived the server: %+v", rest)
	}
}
