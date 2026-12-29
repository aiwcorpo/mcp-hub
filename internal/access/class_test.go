package access

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

func TestGroupMapping(t *testing.T) {
	cases := []struct {
		name   string
		prefix string
		groups []string
		want   map[string]Role
		admin  bool
	}{
		{"no groups", "mcp-", nil, map[string]Role{"jira": RoleNone}, false},
		{"read", "mcp-", []string{"mcp-jira-read"}, map[string]Role{"jira": RoleRead, "wiki": RoleNone}, false},
		{"write alone contains read", "mcp-", []string{"mcp-jira-write"}, map[string]Role{"jira": RoleWrite}, false},
		{"destructive alone contains the rest", "mcp-", []string{"mcp-jira-destructive"}, map[string]Role{"jira": RoleDestructive}, false},
		{"highest of several", "mcp-", []string{"mcp-jira-read", "mcp-jira-destructive", "mcp-jira-write"}, map[string]Role{"jira": RoleDestructive}, false},
		{"servers are independent", "mcp-", []string{"mcp-jira-write", "mcp-wiki-read"}, map[string]Role{"jira": RoleWrite, "wiki": RoleRead, "git": RoleNone}, false},
		{"admin group gives no server role", "mcp-", []string{"mcp-admin"}, map[string]Role{"jira": RoleNone, "admin": RoleNone}, true},
		{"admin plus a role", "mcp-", []string{"mcp-admin", "mcp-jira-read"}, map[string]Role{"jira": RoleRead}, true},
		{"keycloak full path", "mcp-", []string{"/mcp-jira-write"}, map[string]Role{"jira": RoleWrite}, false},
		{"groups without the prefix are ignored", "mcp-", []string{"jira-write", "finance", "team-mcp-jira-write"}, map[string]Role{"jira": RoleNone}, false},
		{"unknown suffix is no role", "mcp-", []string{"mcp-jira-owner", "mcp-jira", "mcp-jira-"}, map[string]Role{"jira": RoleNone}, false},
		{"group names are case sensitive", "mcp-", []string{"MCP-jira-write", "mcp-JIRA-write", "mcp-Admin"}, map[string]Role{"jira": RoleNone, "JIRA": RoleWrite}, false},
		{"custom prefix", "corp.", []string{"corp.jira-read", "mcp-jira-destructive", "corp.admin"}, map[string]Role{"jira": RoleRead}, true},
		{"hyphen in server id", "mcp-", []string{"mcp-team-a-write"}, map[string]Role{"team-a": RoleWrite, "team": RoleNone}, false},
		{"suffix lookalike id", "mcp-", []string{"mcp-a-write-read"}, map[string]Role{"a": RoleNone, "a-write": RoleRead}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := NewPrincipal("s", "u", "", "", c.groups, c.prefix)
			for id, want := range c.want {
				if got := p.RoleFor(id); got != want {
					t.Errorf("RoleFor(%q) = %v, want %v", id, got, want)
				}
			}
			if p.IsAdmin() != c.admin {
				t.Errorf("IsAdmin = %v, want %v", p.IsAdmin(), c.admin)
			}
		})
	}
}

func TestGroupNamesFollowTheTable(t *testing.T) {
	got := GroupNames("mcp-", "jira")
	want := []string{"mcp-jira-read", "mcp-jira-write", "mcp-jira-destructive"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("GroupNames[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if AdminGroup("mcp-") != "mcp-admin" {
		t.Errorf("AdminGroup = %q", AdminGroup("mcp-"))
	}
}

func TestRoleCanCallClass(t *testing.T) {
	roles := []Role{RoleNone, RoleRead, RoleWrite, RoleDestructive}
	classes := []Role{RoleRead, RoleWrite, RoleDestructive}
	for _, r := range roles {
		for _, c := range classes {
			want := r != RoleNone && r >= c
			if got := r.CanCall(c); got != want {
				t.Errorf("%v.CanCall(%v) = %v, want %v", r, c, got, want)
			}
		}
		if r.CanCall(RoleNone) {
			t.Errorf("%v may call a tool without a class", r)
		}
	}
}

func TestProposeClass(t *testing.T) {
	cases := []struct {
		name        string
		annotations string
		want        Role
	}{
		{"no annotations", ``, RoleDestructive},
		{"null", `null`, RoleDestructive},
		{"empty object", `{}`, RoleDestructive},
		{"read only", `{"readOnlyHint":true}`, RoleRead},
		{"read only wins over destructive false", `{"readOnlyHint":true,"destructiveHint":false}`, RoleRead},
		{"read only wins over destructive true", `{"readOnlyHint":true,"destructiveHint":true}`, RoleRead},
		{"read only false alone", `{"readOnlyHint":false}`, RoleDestructive},
		{"explicitly not destructive", `{"destructiveHint":false}`, RoleWrite},
		{"not read only and not destructive", `{"readOnlyHint":false,"destructiveHint":false}`, RoleWrite},
		{"destructive true", `{"destructiveHint":true}`, RoleDestructive},
		{"only other hints", `{"idempotentHint":true,"openWorldHint":false,"title":"x"}`, RoleDestructive},
		{"hint as string is not a hint", `{"readOnlyHint":"true"}`, RoleDestructive},
		{"destructive hint null", `{"destructiveHint":null}`, RoleDestructive},
		{"malformed", `{"readOnlyHint":`, RoleDestructive},
		{"not an object", `[true]`, RoleDestructive},
	}
	for _, c := range cases {
		if got := ProposeClass(json.RawMessage(c.annotations)); got != c.want {
			t.Errorf("%s: ProposeClass(%s) = %v, want %v", c.name, c.annotations, got, c.want)
		}
	}
}

func TestParseClassFailsClosed(t *testing.T) {
	for in, want := range map[string]Role{"read": RoleRead, "write": RoleWrite, "destructive": RoleDestructive, "": RoleDestructive, "READ": RoleDestructive, "admin": RoleDestructive} {
		if got := ParseClass(in); got != want {
			t.Errorf("ParseClass(%q) = %v, want %v", in, got, want)
		}
	}
}

var (
	readOnly = json.RawMessage(`{"readOnlyHint":true}`)
	notDestr = json.RawMessage(`{"destructiveHint":false}`)
	none     = json.RawMessage(`{}`)
	t0       = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
)

func reconcile(cur *store.Tool, annotations json.RawMessage) (store.Tool, []store.AdminEntry) {
	return Reconcile(cur, store.ToolSeen{Name: "t", Description: "d", Annotations: annotations}, "srv", t0.Add(time.Hour))
}

func current(proposed, class string, overridden bool) *store.Tool {
	return &store.Tool{ServerID: "srv", Name: "t", ProposedClass: proposed, Class: class, Overridden: overridden, FirstSeen: t0, LastSeen: t0}
}

func TestReconcileNewToolGetsTheProposal(t *testing.T) {
	for annotations, want := range map[string]string{`{"readOnlyHint":true}`: "read", `{"destructiveHint":false}`: "write", `{}`: "destructive"} {
		got, entries := reconcile(nil, json.RawMessage(annotations))
		if got.Class != want || got.ProposedClass != want || got.Overridden || !got.FirstSeen.Equal(t0.Add(time.Hour)) {
			t.Errorf("%s: %+v", annotations, got)
		}
		if len(entries) != 1 || entries[0].Action != "tool.discovered" || entries[0].TargetID != "srv/t" || entries[0].TargetType != "tool" {
			t.Errorf("%s: entries %+v", annotations, entries)
		}
	}
}

func TestReconcileRaiseAppliesAtOnce(t *testing.T) {
	got, entries := reconcile(current("read", "read", false), none)
	if got.Class != "destructive" || got.ProposedClass != "destructive" || got.Pending() {
		t.Fatalf("after raise: %+v", got)
	}
	if len(entries) != 1 || entries[0].Action != "tool.class_raised" || entries[0].Detail["from"] != "read" || entries[0].Detail["to"] != "destructive" {
		t.Fatalf("entries: %+v", entries)
	}
	got, _ = reconcile(current("read", "read", false), notDestr)
	if got.Class != "write" {
		t.Fatalf("read to write: %+v", got)
	}
}

func TestReconcileLoweringWaitsForAnAdministrator(t *testing.T) {
	got, entries := reconcile(current("destructive", "destructive", false), readOnly)
	if got.Class != "destructive" || got.ProposedClass != "read" || !got.Pending() {
		t.Fatalf("after lowering: %+v", got)
	}
	if len(entries) != 1 || entries[0].Action != "tool.proposal_changed" || entries[0].Detail["pending"] != true {
		t.Fatalf("entries: %+v", entries)
	}

	again, entries := reconcile(&got, readOnly)
	if again.Class != "destructive" || !again.Pending() || len(entries) != 0 {
		t.Fatalf("listing the same proposal again changed something: %+v %+v", again, entries)
	}

	back, entries := reconcile(&got, none)
	if back.Class != "destructive" || back.Pending() || len(entries) != 1 {
		t.Fatalf("proposal withdrawn: %+v %+v", back, entries)
	}
}

func TestReconcileOverrideWinsOverAnnotations(t *testing.T) {
	got, entries := reconcile(current("destructive", "read", true), none)
	if got.Class != "read" || !got.Overridden || got.Pending() {
		t.Fatalf("override moved: %+v", got)
	}
	if len(entries) != 0 {
		t.Fatalf("unchanged proposal logged: %+v", entries)
	}

	got, entries = reconcile(current("destructive", "read", true), readOnly)
	if got.Class != "read" || got.ProposedClass != "read" || !got.Overridden {
		t.Fatalf("override moved: %+v", got)
	}
	if len(entries) != 1 || entries[0].Action != "tool.proposal_changed" || entries[0].Detail["overridden"] != true {
		t.Fatalf("entries: %+v", entries)
	}

	got, _ = reconcile(current("read", "destructive", true), readOnly)
	if got.Class != "destructive" {
		t.Fatalf("an override above the proposal was lowered: %+v", got)
	}
}

func TestReconcileKeepsTimestampsAndRefreshesText(t *testing.T) {
	cur := current("read", "read", false)
	got, _ := Reconcile(cur, store.ToolSeen{Name: "t", Description: "new text", Annotations: readOnly}, "srv", t0.Add(time.Hour))
	if got.Description != "new text" || !got.FirstSeen.Equal(t0) || !got.LastSeen.Equal(t0.Add(time.Hour)) {
		t.Fatalf("%+v", got)
	}
}
