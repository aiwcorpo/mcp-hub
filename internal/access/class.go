package access

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

// A tool class uses the scale of roles: a role may call a tool when it is at
// least as high as the class of the tool.

// ParseClass reads a stored class. Anything unknown counts as destructive, so
// a corrupt row never opens a tool to more people.
func ParseClass(s string) Role {
	switch s {
	case store.ClassRead:
		return RoleRead
	case store.ClassWrite:
		return RoleWrite
	}
	return RoleDestructive
}

// ValidClass reports whether s names a class an administrator may set.
func ValidClass(s string) bool {
	return s == store.ClassRead || s == store.ClassWrite || s == store.ClassDestructive
}

// CanCall reports whether a role may call a tool of the given class.
func (r Role) CanCall(class Role) bool {
	return r != RoleNone && class != RoleNone && r >= class
}

// ProposeClass turns the annotations a server lists for a tool into a class:
// readOnlyHint true is read, an explicit destructiveHint false is write, and
// everything else, including missing or malformed annotations, is destructive.
func ProposeClass(annotations json.RawMessage) Role {
	var a struct {
		ReadOnlyHint    *bool `json:"readOnlyHint"`
		DestructiveHint *bool `json:"destructiveHint"`
	}
	if len(bytes.TrimSpace(annotations)) == 0 || json.Unmarshal(annotations, &a) != nil {
		return RoleDestructive
	}
	switch {
	case a.ReadOnlyHint != nil && *a.ReadOnlyHint:
		return RoleRead
	case a.DestructiveHint != nil && !*a.DestructiveHint:
		return RoleWrite
	}
	return RoleDestructive
}

const (
	systemActorSub  = "system"
	systemActorName = "mcp-hub"
)

// Reconcile decides what the hub stores for a tool a server just listed.
//
//   - A new tool gets the proposed class.
//   - An administrator's override wins over every later change of the annotations;
//     a changed proposal is only recorded next to it.
//   - A proposal above the current class applies at once.
//   - A proposal below the current class waits: the class stays, the proposal is
//     stored, and the tool shows as pending until an administrator accepts it.
//
// Every change of class or proposal yields an admin log entry.
func Reconcile(cur *store.Tool, seen store.ToolSeen, serverID string, now time.Time) (store.Tool, []store.AdminEntry) {
	proposed := ProposeClass(seen.Annotations).String()
	annotations := store.NormalizeAnnotations(seen.Annotations)
	entry := func(action string, detail map[string]any) store.AdminEntry {
		return store.AdminEntry{
			ActorSub: systemActorSub, ActorName: systemActorName, Action: action,
			TargetType: "tool", TargetID: serverID + "/" + seen.Name, Detail: detail, At: now,
		}
	}

	if cur == nil {
		t := store.Tool{
			ServerID: serverID, Name: seen.Name, Description: seen.Description, Annotations: annotations,
			ProposedClass: proposed, Class: proposed, FirstSeen: now, LastSeen: now,
		}
		return t, []store.AdminEntry{entry("tool.discovered", map[string]any{"class": proposed})}
	}

	t := *cur
	t.Description, t.Annotations, t.ProposedClass, t.LastSeen = seen.Description, annotations, proposed, now
	switch {
	case !cur.Overridden && ParseClass(proposed) > ParseClass(cur.Class):
		t.Class = proposed
		return t, []store.AdminEntry{entry("tool.class_raised", map[string]any{"from": cur.Class, "to": proposed})}
	case cur.ProposedClass != proposed:
		detail := map[string]any{"from": cur.ProposedClass, "to": proposed, "class": cur.Class}
		if cur.Overridden {
			detail["overridden"] = true
		} else if proposed != cur.Class {
			detail["pending"] = true
		}
		return t, []store.AdminEntry{entry("tool.proposal_changed", detail)}
	}
	return t, nil
}
