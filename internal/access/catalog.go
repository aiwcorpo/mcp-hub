package access

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

// Catalog keeps the classes of the tools of every server. Tools enter it when
// a server lists them through the hub.
type Catalog struct {
	Store store.Store
	// Admin receives the entries written by Sync, for the stdout log.
	Admin func(store.AdminEntry)
}

// Sync stores what a server listed and returns the rows in the order listed.
func (c *Catalog) Sync(ctx context.Context, serverID string, seen []store.ToolSeen) ([]store.Tool, error) {
	now := time.Now()
	tools, entries, err := c.Store.SyncTools(ctx, serverID, seen, func(cur *store.Tool, s store.ToolSeen) (store.Tool, []store.AdminEntry) {
		return Reconcile(cur, s, serverID, now)
	})
	if err != nil {
		return nil, err
	}
	if c.Admin != nil {
		for _, e := range entries {
			c.Admin(e)
		}
	}
	return tools, nil
}

// ParseListedTool reads one entry of a tools/list answer. ok is false for an
// entry without a usable name, which the hub cannot classify or call.
func ParseListedTool(raw json.RawMessage) (seen store.ToolSeen, ok bool) {
	var t struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Annotations json.RawMessage `json:"annotations"`
	}
	if json.Unmarshal(raw, &t) != nil || t.Name == "" {
		return store.ToolSeen{}, false
	}
	return store.ToolSeen{Name: t.Name, Description: t.Description, Annotations: t.Annotations}, true
}

// ClassOf returns the enforced class of a tool. A tool the hub has not seen
// listed is destructive, and known is false.
func (c *Catalog) ClassOf(ctx context.Context, serverID, name string) (class Role, known bool, err error) {
	t, err := c.Store.GetTool(ctx, serverID, name)
	if errors.Is(err, store.ErrNotFound) {
		return RoleDestructive, false, nil
	}
	if err != nil {
		return RoleNone, false, err
	}
	return ParseClass(t.Class), true, nil
}
