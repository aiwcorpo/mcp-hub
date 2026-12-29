package vault

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeBao struct {
	mu        sync.Mutex
	logins    int
	renews    int
	failRenew bool
	valid     map[string]bool
	secrets   map[string]map[string]any
	lastLogin map[string]any
}

func (f *fakeBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")

	if path == "auth/approle/login" {
		f.logins++
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &f.lastLogin)
		tok := "token-" + string(rune('0'+f.logins))
		f.valid[tok] = true
		reply(200, map[string]any{"auth": map[string]any{"client_token": tok, "lease_duration": 1, "renewable": true}})
		return
	}
	token := r.Header.Get("X-Vault-Token")
	if token == "" {
		token = r.Header.Get("X-OpenBao-Token")
	}
	if !f.valid[token] {
		reply(403, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	switch {
	case path == "auth/token/renew-self":
		f.renews++
		if f.failRenew {
			reply(400, map[string]any{"errors": []string{"max ttl reached"}})
			return
		}
		reply(200, map[string]any{"auth": map[string]any{"client_token": token, "lease_duration": 1, "renewable": true}})
	case path == "auth/token/lookup-self":
		reply(200, map[string]any{"data": map[string]any{"id": token}})
	case strings.HasPrefix(path, "mcp-hub/data/"):
		key := strings.TrimPrefix(path, "mcp-hub/data/")
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			var body struct {
				Data map[string]any `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.secrets[key] = body.Data
			reply(200, map[string]any{"data": map[string]any{"version": 1}})
		case http.MethodGet:
			d, ok := f.secrets[key]
			if !ok {
				reply(404, map[string]any{"errors": []string{}})
				return
			}
			reply(200, map[string]any{"data": map[string]any{"data": d, "metadata": map[string]any{"version": 1}}})
		}
	case strings.HasPrefix(path, "mcp-hub/metadata/") && r.Method == http.MethodDelete:
		delete(f.secrets, strings.TrimPrefix(path, "mcp-hub/metadata/"))
		w.WriteHeader(204)
	default:
		reply(404, map[string]any{"errors": []string{"unsupported " + path}})
	}
}

func newTestClient(t *testing.T) (*Client, *fakeBao) {
	t.Helper()
	fb := &fakeBao{valid: map[string]bool{}, secrets: map[string]map[string]any{}}
	srv := httptest.NewServer(fb)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	roleFile := filepath.Join(dir, "role")
	secretFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(roleFile, []byte("role-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte("secret-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{Addr: srv.URL, RoleIDFile: roleFile, SecretIDFile: secretFile, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return c, fb
}

func TestConnectAndRoundTrip(t *testing.T) {
	c, fb := newTestClient(t)
	ctx := context.Background()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if fb.lastLogin["role_id"] != "role-1" || fb.lastLogin["secret_id"] != "secret-1" {
		t.Fatalf("login payload = %v", fb.lastLogin)
	}
	if err := c.Ready(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := c.Get(ctx, "pat/a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing secret err = %v", err)
	}
	if err := c.Put(ctx, "pat/a", map[string]string{"token": "s3cret"}); err != nil {
		t.Fatal(err)
	}
	got, err := c.Get(ctx, "pat/a")
	if err != nil || got["token"] != "s3cret" {
		t.Fatalf("get = %v, %v", got, err)
	}
	if err := c.Delete(ctx, "pat/a"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, "pat/a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("secret survived delete: %v", err)
	}
}

func TestReloginAfterTokenRevoked(t *testing.T) {
	c, fb := newTestClient(t)
	ctx := context.Background()
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	fb.mu.Lock()
	fb.valid = map[string]bool{}
	fb.mu.Unlock()

	if err := c.Put(ctx, "pat/b", map[string]string{"token": "x"}); err != nil {
		t.Fatalf("put after revocation: %v", err)
	}
	if fb.logins != 2 {
		t.Fatalf("logins = %d, want 2", fb.logins)
	}
}

func TestRenewLoopRenewsThenLogsInAgain(t *testing.T) {
	c, fb := newTestClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lease, err := c.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go c.Renew(ctx, lease)

	waitFor(t, 4*time.Second, func() bool { fb.mu.Lock(); defer fb.mu.Unlock(); return fb.renews >= 1 })

	fb.mu.Lock()
	fb.failRenew = true
	fb.mu.Unlock()
	waitFor(t, 4*time.Second, func() bool { fb.mu.Lock(); defer fb.mu.Unlock(); return fb.logins >= 2 })
}

func TestConnectRetriesUntilContextEnds(t *testing.T) {
	c, err := New(Config{Addr: "http://127.0.0.1:1", RoleIDFile: "/nonexistent", SecretIDFile: "/nonexistent", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if _, err := c.Connect(ctx); err == nil {
		t.Fatal("connect succeeded without credentials")
	}
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}
