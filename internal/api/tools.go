package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

type toolBody struct {
	Name          string          `json:"name"`
	Description   string          `json:"description"`
	Annotations   json.RawMessage `json:"annotations"`
	ProposedClass string          `json:"proposedClass"`
	Class         string          `json:"class"`
	Overridden    bool            `json:"overridden"`
	Pending       bool            `json:"pending"`
	FirstSeen     time.Time       `json:"firstSeen"`
	LastSeen      time.Time       `json:"lastSeen"`
}

func toToolBody(t store.Tool) toolBody {
	ann := t.Annotations
	if len(ann) == 0 {
		ann = json.RawMessage("{}")
	}
	return toolBody{
		Name: t.Name, Description: t.Description, Annotations: ann, ProposedClass: t.ProposedClass, Class: t.Class,
		Overridden: t.Overridden, Pending: t.Pending(), FirstSeen: t.FirstSeen, LastSeen: t.LastSeen,
	}
}

// toolAudit is the admin log entry of an administrator's change of a class.
// The entry is also kept in written, for the stdout log once the change is committed.
func toolAudit(p *access.Principal, action, serverID string, written *store.AdminEntry) store.ToolChange {
	return func(before, after store.Tool) store.AdminEntry {
		*written = store.AdminEntry{
			ActorSub: p.Subject, ActorName: p.DisplayName(), Action: action, TargetType: "tool",
			TargetID: serverID + "/" + after.Name,
			Detail:   map[string]any{"from": before.Class, "to": after.Class, "proposed": after.ProposedClass, "overridden": after.Overridden},
		}
		return *written
	}
}

func (a *API) listTools(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := a.Store.GetServer(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no such server")
		return
	} else if err != nil {
		a.serverError(w, r, err)
		return
	}
	tools, err := a.Store.ListTools(r.Context(), id)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	out := make([]toolBody, len(tools))
	for i, t := range tools {
		out[i] = toToolBody(t)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (a *API) setToolClass(w http.ResponseWriter, r *http.Request) {
	p, ok := a.requireAdmin(w, r)
	if !ok {
		return
	}
	var in struct {
		Class string `json:"class"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	if !access.ValidClass(in.Class) {
		invalidField(w, "class", `must be "read", "write" or "destructive"`)
		return
	}
	id := r.PathValue("id")
	var entry store.AdminEntry
	t, err := a.Store.SetToolClass(r.Context(), id, r.PathValue("tool"), in.Class, toolAudit(p, "tool.class_set", id, &entry))
	a.finishToolChange(w, r, t, entry, err)
}

func (a *API) clearToolClass(w http.ResponseWriter, r *http.Request) {
	p, ok := a.requireAdmin(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var entry store.AdminEntry
	t, err := a.Store.ClearToolOverride(r.Context(), id, r.PathValue("tool"), toolAudit(p, "tool.override_cleared", id, &entry))
	a.finishToolChange(w, r, t, entry, err)
}

func (a *API) finishToolChange(w http.ResponseWriter, r *http.Request, t store.Tool, entry store.AdminEntry, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no such tool, tools appear after a server lists them through the hub")
		return
	}
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	a.Calls.Admin(entry)
	writeJSON(w, http.StatusOK, toToolBody(t))
}
