package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeServer struct {
	t          *testing.T
	mu         sync.Mutex
	sessions   map[string]bool
	initCount  atomic.Int32
	seen       []string
	stream     bool
	refuseAuth bool
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(body, &msg)
	f.mu.Lock()
	f.seen = append(f.seen, msg.Method+"|"+r.Header.Get("Authorization")+"|"+r.Header.Get("Mcp-Session-Id")+"|"+r.Header.Get("Mcp-Protocol-Version"))
	f.mu.Unlock()
	if f.refuseAuth {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch msg.Method {
	case "initialize":
		n := f.initCount.Add(1)
		sid := "s" + string(rune('0'+n))
		f.mu.Lock()
		f.sessions[sid] = true
		f.mu.Unlock()
		w.Header().Set("Mcp-Session-Id", sid)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(msg.ID) + `,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`))
		return
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	}
	f.mu.Lock()
	ok := f.sessions[r.Header.Get("Mcp-Session-Id")]
	f.mu.Unlock()
	if !ok {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	if f.stream {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n")
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{\"wrong\":true}}\n\n")
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":"+string(msg.ID)+",\"result\":{\"ok\":true}}\n\n")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(msg.ID) + `,"result":{"echo":"` + msg.Method + `"}}`))
}

func newClient(t *testing.T, f *fakeServer) (*Client, Target) {
	t.Helper()
	f.t = t
	f.sessions = map[string]bool{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &Client{HTTP: srv.Client(), Version: "test"}, Target{URL: srv.URL, Authorization: "Bearer pat"}
}

func TestSessionIsReusedPerKey(t *testing.T) {
	f := &fakeServer{}
	c, target := newClient(t, f)
	ctx := context.Background()
	for range 3 {
		if _, err := c.Call(ctx, Key{"u1", "srv"}, target, "tools/list", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if f.initCount.Load() != 1 {
		t.Fatalf("initialize ran %d times for one key", f.initCount.Load())
	}
	if _, err := c.Call(ctx, Key{"u2", "srv"}, target, "tools/list", nil, nil); err != nil {
		t.Fatal(err)
	}
	if f.initCount.Load() != 2 {
		t.Fatalf("a second user shared the session: %d initializations", f.initCount.Load())
	}
	last := f.seen[len(f.seen)-1]
	if last != "tools/list|Bearer pat|s2|2025-06-18" {
		t.Fatalf("last request = %q", last)
	}
}

func TestLostSessionIsRecreatedOnce(t *testing.T) {
	f := &fakeServer{}
	c, target := newClient(t, f)
	ctx := context.Background()
	if _, err := c.Call(ctx, Key{"u", "srv"}, target, "tools/list", nil, nil); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.sessions = map[string]bool{}
	f.mu.Unlock()
	res, err := c.Call(ctx, Key{"u", "srv"}, target, "tools/list", nil, nil)
	if err != nil || !strings.Contains(string(res), "tools/list") {
		t.Fatalf("%s, %v", res, err)
	}
	if f.initCount.Load() != 2 {
		t.Fatalf("initializations = %d", f.initCount.Load())
	}
}

func TestStreamedAnswerDeliversNotificationsAndTheMatchingResult(t *testing.T) {
	f := &fakeServer{stream: true}
	c, target := newClient(t, f)
	var notes []string
	res, err := c.Call(context.Background(), Key{"u", "srv"}, target, "tools/call", map[string]any{"name": "x"}, func(raw json.RawMessage) {
		notes = append(notes, string(raw))
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(res) != `{"ok":true}` {
		t.Fatalf("result = %s", res)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "notifications/progress") {
		t.Fatalf("notifications = %v", notes)
	}
}

func TestRefusedCredentialIsReported(t *testing.T) {
	f := &fakeServer{refuseAuth: true}
	c, target := newClient(t, f)
	_, err := c.Call(context.Background(), Key{"u", "srv"}, target, "tools/list", nil, nil)
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v", err)
	}
}

func TestRPCErrorIsReturnedAsIs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &msg)
		switch msg.Method {
		case "initialize":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(msg.ID) + `,"result":{"protocolVersion":"2025-06-18"}}`))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(msg.ID) + `,"error":{"code":-32602,"message":"bad params"}}`))
		}
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client()}
	_, err := c.Call(context.Background(), Key{"u", "s"}, Target{URL: srv.URL}, "tools/call", nil, nil)
	var rpc *RPCError
	if !errors.As(err, &rpc) || rpc.Code != -32602 || rpc.Message != "bad params" {
		t.Fatalf("err = %v", err)
	}
}

func TestNewTargetLayout(t *testing.T) {
	cases := []struct {
		name                          string
		inter, user, userType         string
		auth, credential, credentialT string
	}{
		{"OAuth only", "", "oauth-tok", CredentialTypeOAuth, "Bearer oauth-tok", "", ""},
		{"PAT only", "", "pat", CredentialTypeSecret, "Bearer pat", "", ""},
		{"intermediary only", "inter", "", "", "Bearer inter", "", ""},
		{"intermediary and OAuth", "inter", "oauth-tok", CredentialTypeOAuth, "Bearer inter", "oauth-tok", "user-oauth"},
		{"intermediary and PAT", "inter", "pat", CredentialTypeSecret, "Bearer inter", "pat", "user-secret"},
		{"nothing", "", "", "", "", "", ""},
	}
	for _, c := range cases {
		got := NewTarget("https://x.test/mcp", c.inter, c.user, c.userType)
		if got.Authorization != c.auth || got.Credential != c.credential || got.CredentialType != c.credentialT {
			t.Errorf("%s: %+v", c.name, got)
		}
		h := http.Header{"Cookie": {"a=b"}, "X-Mcp-Credential": {"stale"}, "Authorization": {"stale"}}
		got.SetHeaders(h)
		if h.Get("Authorization") != c.auth || h.Get("X-MCP-Credential") != c.credential || h.Get("X-MCP-Credential-Type") != c.credentialT {
			t.Errorf("%s: headers %v", c.name, h)
		}
	}
}

func TestRefusedErrorCarriesTheStatus(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		c := &Client{HTTP: srv.Client()}
		_, err := c.Call(context.Background(), Key{"u", "s"}, Target{URL: srv.URL}, "tools/list", nil, nil)
		srv.Close()
		if !errors.Is(err, ErrRefused) || Unauthorized(err) != (status == http.StatusUnauthorized) {
			t.Errorf("status %d: err = %v, unauthorized = %v", status, err, Unauthorized(err))
		}
	}
}

func TestWaitingForASessionEndsWithTheCallersContext(t *testing.T) {
	reached, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(reached)
		<-release
	}))
	defer srv.Close()
	defer close(release)
	c, target, key := &Client{HTTP: srv.Client()}, Target{URL: srv.URL}, Key{"u", "srv"}

	// The first caller has no deadline and is stuck in initialize.
	go func() { _, _ = c.Call(context.Background(), key, target, "tools/call", nil, nil) }()
	<-reached

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.Call(ctx, key, target, "tools/list", nil, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want the deadline of the caller", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second caller waits for the first one's initialize without a limit")
	}
}
