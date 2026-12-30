// Package memory is an in-process store.Store for tests. It is checked against
// the same contract suite as the Postgres implementation.
package memory

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

type credKey struct{ user, server string }

type toolKey struct{ server, name string }

// Store keeps everything in maps guarded by one mutex.
type Store struct {
	mu       sync.Mutex
	servers  map[string]store.Server
	creds    map[credKey]store.CredentialRef
	tools    map[toolKey]store.Tool
	calls    []store.Call
	admin    []store.AdminEntry
	users    map[string]string
	sessions map[string]store.Session
	nextCall int64
	nextAdm  int64
}

// New returns an empty store.
func New() *Store {
	return &Store{
		servers:  map[string]store.Server{},
		creds:    map[credKey]store.CredentialRef{},
		tools:    map[toolKey]store.Tool{},
		users:    map[string]string{},
		sessions: map[string]store.Session{},
	}
}

func (m *Store) Close() {}

func (m *Store) audit(e store.AdminEntry) {
	m.nextAdm++
	e.ID = m.nextAdm
	if e.At.IsZero() {
		e.At = time.Now()
	}
	m.admin = append(m.admin, e)
}

func (m *Store) CreateServer(_ context.Context, s store.Server, audit store.AdminEntry) (store.Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.servers[s.ID]; ok {
		return store.Server{}, store.ErrExists
	}
	now := time.Now()
	s.CreatedAt, s.UpdatedAt = now, now
	m.servers[s.ID] = s
	m.audit(audit)
	return s, nil
}

func (m *Store) GetServer(_ context.Context, id string) (store.Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.servers[id]
	if !ok {
		return store.Server{}, store.ErrNotFound
	}
	return s, nil
}

func (m *Store) ListServers(context.Context) ([]store.Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.Server, 0, len(m.servers))
	for _, s := range m.servers {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Store) UpdateServer(_ context.Context, s store.Server, audit store.AdminEntry) (store.Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.servers[s.ID]
	if !ok {
		return store.Server{}, store.ErrNotFound
	}
	old.DisplayName, old.URL, old.CredentialKind, old.Intermediary, old.OAuth = s.DisplayName, s.URL, s.CredentialKind, s.Intermediary, s.OAuth
	old.UpdatedAt = time.Now()
	m.servers[s.ID] = old
	m.audit(audit)
	return old, nil
}

func (m *Store) DeleteServer(_ context.Context, id string, audit store.AdminEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.servers[id]; !ok {
		return store.ErrNotFound
	}
	delete(m.servers, id)
	for k := range m.creds {
		if k.server == id {
			delete(m.creds, k)
		}
	}
	for k := range m.tools {
		if k.server == id {
			delete(m.tools, k)
		}
	}
	m.audit(audit)
	return nil
}

func (m *Store) SyncTools(_ context.Context, serverID string, seen []store.ToolSeen, decide store.ToolDecider) ([]store.Tool, []store.AdminEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.servers[serverID]; !ok {
		return nil, nil, store.ErrNotFound
	}
	var out []store.Tool
	var entries []store.AdminEntry
	for _, s := range store.DedupeSeen(seen) {
		var cur *store.Tool
		if t, ok := m.tools[toolKey{serverID, s.Name}]; ok {
			cur = &t
		}
		decided, es := decide(cur, s)
		if store.NeedsWrite(cur, decided) {
			m.tools[toolKey{serverID, s.Name}] = decided
		}
		for _, e := range es {
			m.audit(e)
			entries = append(entries, e)
		}
		out = append(out, decided)
	}
	return out, entries, nil
}

func (m *Store) GetTool(_ context.Context, serverID, name string) (store.Tool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tools[toolKey{serverID, name}]
	if !ok {
		return store.Tool{}, store.ErrNotFound
	}
	return t, nil
}

func (m *Store) ListTools(_ context.Context, serverID string) ([]store.Tool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.Tool
	for k, t := range m.tools {
		if k.server == serverID {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Store) changeTool(serverID, name string, audit store.ToolChange, apply func(*store.Tool)) (store.Tool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tools[toolKey{serverID, name}]
	if !ok {
		return store.Tool{}, store.ErrNotFound
	}
	before := t
	apply(&t)
	m.tools[toolKey{serverID, name}] = t
	m.audit(audit(before, t))
	return t, nil
}

func (m *Store) SetToolClass(_ context.Context, serverID, name, class string, audit store.ToolChange) (store.Tool, error) {
	return m.changeTool(serverID, name, audit, func(t *store.Tool) { t.Class, t.Overridden = class, true })
}

func (m *Store) ClearToolOverride(_ context.Context, serverID, name string, audit store.ToolChange) (store.Tool, error) {
	return m.changeTool(serverID, name, audit, func(t *store.Tool) { t.Class, t.Overridden = t.ProposedClass, false })
}

func (m *Store) PutCredentialRef(_ context.Context, r store.CredentialRef) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.servers[r.ServerID]; !ok {
		return store.ErrNotFound
	}
	k := credKey{r.UserSub, r.ServerID}
	now := time.Now()
	if old, ok := m.creds[k]; ok {
		r.CreatedAt = old.CreatedAt
	} else {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	m.creds[k] = r
	return nil
}

func (m *Store) GetCredentialRef(_ context.Context, userSub, serverID string) (store.CredentialRef, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.creds[credKey{userSub, serverID}]
	if !ok {
		return store.CredentialRef{}, store.ErrNotFound
	}
	return r, nil
}

func (m *Store) listCreds(match func(store.CredentialRef) bool) []store.CredentialRef {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.CredentialRef
	for _, r := range m.creds {
		if match(r) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ServerID != out[j].ServerID {
			return out[i].ServerID < out[j].ServerID
		}
		return out[i].UserSub < out[j].UserSub
	})
	return out
}

func (m *Store) ListUserCredentialRefs(_ context.Context, userSub string) ([]store.CredentialRef, error) {
	return m.listCreds(func(r store.CredentialRef) bool { return r.UserSub == userSub }), nil
}

func (m *Store) ListServerCredentialRefs(_ context.Context, serverID string) ([]store.CredentialRef, error) {
	return m.listCreds(func(r store.CredentialRef) bool { return r.ServerID == serverID }), nil
}

func (m *Store) DeleteCredentialRef(_ context.Context, userSub, serverID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.creds, credKey{userSub, serverID})
	return nil
}

func (m *Store) DeleteCredentialRefAt(_ context.Context, userSub, serverID string, updatedAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := credKey{userSub, serverID}
	r, ok := m.creds[k]
	if !ok || !r.UpdatedAt.Equal(updatedAt) {
		return false, nil
	}
	delete(m.creds, k)
	return true, nil
}

func (m *Store) DeleteServerCredentialRefs(_ context.Context, serverID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.creds {
		if k.server == serverID {
			delete(m.creds, k)
		}
	}
	return nil
}

func (m *Store) AppendCall(_ context.Context, c store.Call) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextCall++
	c.ID = m.nextCall
	if c.At.IsZero() {
		c.At = time.Now()
	}
	m.calls = append(m.calls, c)
	return nil
}

func (m *Store) ListCalls(_ context.Context, f store.CallFilter) ([]store.Call, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit := store.ClampLimit(f.Limit)
	var out []store.Call
	for i := len(m.calls) - 1; i >= 0 && len(out) < limit; i-- {
		c := m.calls[i]
		if (f.ServerID != "" && c.ServerID != f.ServerID) || (f.UserSub != "" && c.UserSub != f.UserSub) || (f.BeforeID != 0 && c.ID >= f.BeforeID) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func (m *Store) PurgeLogs(_ context.Context, before time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	calls := m.calls[:0]
	for _, c := range m.calls {
		if c.At.Before(before) {
			n++
			continue
		}
		calls = append(calls, c)
	}
	m.calls = calls
	admin := m.admin[:0]
	for _, e := range m.admin {
		if e.At.Before(before) {
			n++
			continue
		}
		admin = append(admin, e)
	}
	m.admin = admin
	return n, nil
}

func (m *Store) AppendAdmin(_ context.Context, e store.AdminEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audit(e)
	return nil
}

func (m *Store) ListAdmin(_ context.Context, beforeID int64, limit int) ([]store.AdminEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit = store.ClampLimit(limit)
	var out []store.AdminEntry
	for i := len(m.admin) - 1; i >= 0 && len(out) < limit; i-- {
		if beforeID != 0 && m.admin[i].ID >= beforeID {
			continue
		}
		out = append(out, m.admin[i])
	}
	return out, nil
}

func (m *Store) SetLocalUser(_ context.Context, username, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users[username] = passwordHash
	return nil
}

func (m *Store) GetLocalUserHash(_ context.Context, username string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.users[username]
	if !ok {
		return "", store.ErrNotFound
	}
	return h, nil
}

func (m *Store) CreateSession(_ context.Context, s store.Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[s.IDHash]; ok {
		return store.ErrExists
	}
	m.sessions[s.IDHash] = s
	return nil
}

func (m *Store) GetSession(_ context.Context, idHash string) (store.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[idHash]
	if !ok {
		return store.Session{}, store.ErrNotFound
	}
	return s, nil
}

func (m *Store) DeleteSession(_ context.Context, idHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, idHash)
	return nil
}

func (m *Store) PurgeSessions(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for k, s := range m.sessions {
		if s.ExpiresAt.Before(now) {
			delete(m.sessions, k)
			n++
		}
	}
	return n, nil
}

var _ store.Store = (*Store)(nil)
