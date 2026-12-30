package access

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

// stripHints removes every member that Go would decode into readOnlyHint or
// destructiveHint. Field matching in encoding/json ignores case, so the
// comparison does too.
func stripHints(annotations []byte) ([]byte, bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(annotations, &obj) != nil || obj == nil {
		return nil, false
	}
	for k := range obj {
		if l := strings.ToLower(k); l == "readonlyhint" || l == "destructivehint" {
			delete(obj, k)
		}
	}
	out, err := json.Marshal(obj)
	return out, err == nil
}

// A server decides the annotations of its tools, so they are untrusted. The
// rules under test: only an explicit hint opens a tool below destructive, and
// a listing never lowers the enforced class by itself.
func FuzzProposeClass(f *testing.F) {
	for _, s := range []string{
		``, `null`, `{}`, `[]`, `"read"`, `{"readOnlyHint":true}`, `{"readOnlyHint":false}`,
		`{"destructiveHint":false}`, `{"destructiveHint":true}`, `{"readOnlyHint":"true"}`,
		`{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"title":"Create issue"}`,
		`{"readonlyhint":true}`, `{"readOnlyHint":true,"readOnlyHint":false}`, `{"readOnlyHint":1}`,
		`{"title":"Search","openWorldHint":true}`,
	} {
		for _, cur := range []string{store.ClassRead, store.ClassWrite, store.ClassDestructive, "", "admin"} {
			f.Add(s, cur, s, false)
			f.Add(s, cur, `{"readOnlyHint":true}`, true)
		}
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	f.Fuzz(func(t *testing.T, annotations, curClass, curAnnotations string, overridden bool) {
		got := ProposeClass(json.RawMessage(annotations))
		if got != RoleRead && got != RoleWrite && got != RoleDestructive {
			t.Fatalf("ProposeClass(%q) = %v, not a class", annotations, got)
		}
		if got != RoleDestructive {
			if stripped, ok := stripHints([]byte(annotations)); !ok {
				t.Fatalf("ProposeClass(%q) = %v for annotations that are not an object", annotations, got)
			} else if c := ProposeClass(stripped); c != RoleDestructive {
				t.Fatalf("ProposeClass(%q) = %v without any hint", stripped, c)
			}
		}

		seen := store.ToolSeen{Name: "tool", Annotations: json.RawMessage(annotations)}
		fresh, _ := Reconcile(nil, seen, "srv", now)
		if fresh.Class != got.String() || fresh.ProposedClass != got.String() {
			t.Fatalf("new tool: class %q, proposed %q, want %q", fresh.Class, fresh.ProposedClass, got)
		}

		cur := &store.Tool{
			ServerID: "srv", Name: "tool", Annotations: json.RawMessage(curAnnotations),
			ProposedClass: ProposeClass(json.RawMessage(curAnnotations)).String(), Class: curClass, Overridden: overridden,
		}
		next, entries := Reconcile(cur, seen, "srv", now)
		switch {
		case overridden && next.Class != curClass:
			t.Fatalf("override %q changed to %q by a listing", curClass, next.Class)
		case ParseClass(next.Class) < ParseClass(curClass):
			t.Fatalf("class lowered from %q to %q without an administrator", curClass, next.Class)
		case !overridden && ParseClass(next.Class) < got:
			t.Fatalf("class %q stays below the proposal %v", next.Class, got)
		}
		if next.Class != curClass && len(entries) == 0 {
			t.Fatalf("class changed from %q to %q without an admin log entry", curClass, next.Class)
		}
	})
}
