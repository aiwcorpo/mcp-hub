package store

import (
	"encoding/json"
	"reflect"
	"time"
)

// Tool classes, the same words as the roles that may call them.
const (
	ClassRead        = "read"
	ClassWrite       = "write"
	ClassDestructive = "destructive"
)

// Tool is one tool of a registered server as the hub knows it. Class is what
// the hub enforces. ProposedClass is what the annotations of the server ask
// for. They differ while a lowering waits for an administrator, and after an
// override.
type Tool struct {
	ServerID      string
	Name          string
	Description   string
	Annotations   json.RawMessage
	ProposedClass string
	Class         string
	Overridden    bool
	FirstSeen     time.Time
	LastSeen      time.Time
}

// Pending reports a proposal that waits for an administrator.
func (t Tool) Pending() bool { return !t.Overridden && t.ProposedClass != t.Class }

// ToolSeen is a tool as listed by the server.
type ToolSeen struct {
	Name        string
	Description string
	Annotations json.RawMessage
}

// ToolDecider runs inside the transaction of SyncTools for every listed tool.
// cur is nil for a tool that is new. It returns the row to store and the admin
// log entries to write with it.
type ToolDecider func(cur *Tool, seen ToolSeen) (Tool, []AdminEntry)

// ToolChange builds the admin log entry of an administrator's change from the
// rows before and after it.
type ToolChange func(before, after Tool) AdminEntry

// sameContent compares everything but the timestamps.
func (t Tool) sameContent(o Tool) bool {
	return t.Description == o.Description && sameJSON(t.Annotations, o.Annotations) &&
		t.ProposedClass == o.ProposedClass && t.Class == o.Class && t.Overridden == o.Overridden
}

// sameJSON compares by value: jsonb comes back from Postgres with different
// whitespace than the compact form the hub stores.
func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return string(a) == string(b)
	}
	return reflect.DeepEqual(x, y)
}

// lastSeenSlack is how stale last_seen may get before an otherwise unchanged
// tool is written again, so that listing tools does not write on every call.
const lastSeenSlack = 10 * time.Minute

// NeedsWrite reports whether decided differs from cur enough to be stored.
func NeedsWrite(cur *Tool, decided Tool) bool {
	return cur == nil || !cur.sameContent(decided) || decided.LastSeen.Sub(cur.LastSeen) > lastSeenSlack
}

// DedupeSeen drops repeated names, keeping the last listing of each.
func DedupeSeen(seen []ToolSeen) []ToolSeen {
	last := make(map[string]int, len(seen))
	for i, s := range seen {
		last[s.Name] = i
	}
	out := make([]ToolSeen, 0, len(last))
	for i, s := range seen {
		if last[s.Name] == i {
			out = append(out, s)
		}
	}
	return out
}

// NormalizeAnnotations returns compact JSON for an annotations object, "{}" for
// anything that is not one.
func NormalizeAnnotations(raw json.RawMessage) json.RawMessage {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return json.RawMessage("{}")
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return json.RawMessage("{}")
	}
	return out
}
