package intermediary

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type endpoint struct {
	srv       *httptest.Server
	calls     atomic.Int32
	expiresIn int
	status    int
	body      string
	delay     time.Duration
	lastForm  atomic.Value
	lastAuth  atomic.Value
}

func newEndpoint(t *testing.T) *endpoint {
	t.Helper()
	e := &endpoint{expiresIn: 300, status: 200}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := e.calls.Add(1)
		_ = r.ParseForm()
		e.lastForm.Store(r.PostForm.Encode())
		e.lastAuth.Store(r.Header.Get("Authorization"))
		time.Sleep(e.delay)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(e.status)
		if e.body != "" {
			_, _ = w.Write([]byte(e.body))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("tok-%d", n), "token_type": "Bearer", "expires_in": e.expiresIn})
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *endpoint) cfg() Config {
	return Config{TokenURL: e.srv.URL, ClientID: "hub client", ClientSecret: "p@ss:word", Scope: "a b", Audience: "kong"}
}

func newTokens() (*Tokens, *clock) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	return &Tokens{HTTP: http.DefaultClient, Now: c.now}, c
}

func TestTTL(t *testing.T) {
	for _, c := range []struct{ in, want time.Duration }{
		{300 * time.Second, 270 * time.Second},
		{3600 * time.Second, 3570 * time.Second},
		{86400 * time.Second, 3570 * time.Second},
		{40 * time.Second, 10 * time.Second},
		{30 * time.Second, 10 * time.Second},
		{10 * time.Second, 10 * time.Second},
		{5 * time.Second, 5 * time.Second},
		{1 * time.Second, 1 * time.Second},
	} {
		if got := TTL(c.in); got != c.want {
			t.Errorf("TTL(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestFetchSendsClientCredentials(t *testing.T) {
	e := newEndpoint(t)
	tok, err := Fetch(context.Background(), http.DefaultClient, e.cfg())
	if err != nil || tok.Value != "tok-1" || tok.ExpiresIn != 300*time.Second {
		t.Fatalf("token = %+v, %v", tok, err)
	}
	if got := e.lastForm.Load(); got != "audience=kong&grant_type=client_credentials&scope=a+b" {
		t.Errorf("form = %v", got)
	}
	req, _ := http.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", e.lastAuth.Load().(string))
	id, secret, ok := req.BasicAuth()
	if !ok || id != "hub+client" || secret != "p%40ss%3Aword" {
		t.Errorf("basic auth = %q %q %v", id, secret, ok)
	}
}

func TestCacheUntilTTLThenFetchAgain(t *testing.T) {
	e := newEndpoint(t)
	tk, clk := newTokens()
	for range 3 {
		if tok, err := tk.Token(context.Background(), "s", e.cfg()); err != nil || tok != "tok-1" {
			t.Fatalf("token = %q, %v", tok, err)
		}
	}
	clk.advance(269 * time.Second)
	if tok, _ := tk.Token(context.Background(), "s", e.cfg()); tok != "tok-1" {
		t.Errorf("token before the ttl = %q", tok)
	}
	clk.advance(2 * time.Second)
	if tok, _ := tk.Token(context.Background(), "s", e.cfg()); tok != "tok-2" {
		t.Errorf("token after the ttl = %q", tok)
	}
	if e.calls.Load() != 2 {
		t.Errorf("fetches = %d, want 2", e.calls.Load())
	}
}

func TestCacheIsPerServerAndDropsOnChangedConfig(t *testing.T) {
	e := newEndpoint(t)
	tk, _ := newTokens()
	a, _ := tk.Token(context.Background(), "a", e.cfg())
	b, _ := tk.Token(context.Background(), "b", e.cfg())
	if a == b {
		t.Error("two servers share a token")
	}
	changed := e.cfg()
	changed.ClientSecret = "other"
	if c, _ := tk.Token(context.Background(), "a", changed); c == a {
		t.Error("a new secret kept the old token")
	}
}

func TestParallelCallersShareOneFetch(t *testing.T) {
	e := newEndpoint(t)
	e.delay = 100 * time.Millisecond
	tk, _ := newTokens()
	var wg sync.WaitGroup
	got := make([]string, 20)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], _ = tk.Token(context.Background(), "s", e.cfg())
		}()
	}
	wg.Wait()
	if e.calls.Load() != 1 {
		t.Errorf("fetches = %d, want 1", e.calls.Load())
	}
	for _, g := range got {
		if g != "tok-1" {
			t.Fatalf("tokens = %v", got)
		}
	}
}

func TestWaiterCancelsWithoutAbortingTheFetch(t *testing.T) {
	e := newEndpoint(t)
	e.delay = 100 * time.Millisecond
	tk, _ := newTokens()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := tk.Token(ctx, "s", e.cfg()); done <- err }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if tok, err := tk.Token(context.Background(), "s", e.cfg()); err != nil || tok != "tok-1" || e.calls.Load() != 1 {
		t.Errorf("after cancel: %q %v, fetches %d", tok, err, e.calls.Load())
	}
}

func TestRepeatedInvalidationFetchesAtMostOncePerBackoff(t *testing.T) {
	e := newEndpoint(t)
	tk, clk := newTokens()
	for range 20 {
		tok, _ := tk.Token(context.Background(), "s", e.cfg())
		tk.Invalidate("s", tok)
	}
	if n := e.calls.Load(); n != 1 {
		t.Fatalf("fetches within one backoff window = %d, want 1", n)
	}
	clk.advance(failureBackoff)
	for range 20 {
		tok, _ := tk.Token(context.Background(), "s", e.cfg())
		tk.Invalidate("s", tok)
	}
	if n := e.calls.Load(); n != 2 {
		t.Errorf("fetches after the window = %d, want 2", n)
	}
}

func TestInvalidateDropsOnlyTheSentToken(t *testing.T) {
	e := newEndpoint(t)
	tk, clk := newTokens()
	first, _ := tk.Token(context.Background(), "s", e.cfg())
	tk.Invalidate("s", "something else")
	if tok, _ := tk.Token(context.Background(), "s", e.cfg()); tok != first {
		t.Fatal("a token that was not sent was dropped")
	}
	tk.Invalidate("s", first)
	if tok, _ := tk.Token(context.Background(), "s", e.cfg()); tok != first {
		t.Fatal("a token issued a moment ago was dropped")
	}
	clk.advance(failureBackoff)
	tk.Invalidate("s", first)
	second, _ := tk.Token(context.Background(), "s", e.cfg())
	if second == first || e.calls.Load() != 2 {
		t.Errorf("after 401: %q, fetches %d", second, e.calls.Load())
	}
	tk.Invalidate("s", first)
	if tok, _ := tk.Token(context.Background(), "s", e.cfg()); tok != second {
		t.Error("a stale 401 dropped the newer token")
	}
}

func TestFailureIsRememberedForTenSeconds(t *testing.T) {
	e := newEndpoint(t)
	e.status, e.body = 401, `{"error":"invalid_client","error_description":"secret leaked here"}`
	tk, clk := newTokens()
	_, err := tk.Token(context.Background(), "s", e.cfg())
	var fe *FetchError
	if !errors.As(err, &fe) || fe.Kind != KindRejected || fe.Status != 401 || fe.Detail != "invalid_client" {
		t.Fatalf("err = %#v", err)
	}
	if strings.Contains(err.Error(), "leaked") {
		t.Error("the description of the endpoint went into the error")
	}
	for range 3 {
		_, _ = tk.Token(context.Background(), "s", e.cfg())
	}
	if e.calls.Load() != 1 {
		t.Errorf("fetches within the backoff = %d", e.calls.Load())
	}
	e.status, e.body = 200, ""
	clk.advance(11 * time.Second)
	if tok, err := tk.Token(context.Background(), "s", e.cfg()); err != nil || tok == "" {
		t.Errorf("after the backoff: %q %v", tok, err)
	}
	tk.Forget("s")
	if _, ok := tk.entries["s"]; ok {
		t.Error("Forget kept the entry")
	}
}

func TestAnswersThatAreNoTokenResponse(t *testing.T) {
	long := strings.Repeat("a", 8193)
	cases := map[string]string{
		"not json":       `<html>`,
		"array":          `[]`,
		"no token":       `{"token_type":"Bearer"}`,
		"empty token":    `{"access_token":"","token_type":"Bearer"}`,
		"long token":     `{"access_token":"` + long + `","token_type":"Bearer"}`,
		"space in token": `{"access_token":"a b","token_type":"Bearer"}`,
		"wrong type":     `{"access_token":"a","token_type":"mac"}`,
		"no type":        `{"access_token":"a"}`,
		"zero expiry":    `{"access_token":"a","token_type":"Bearer","expires_in":0}`,
		"huge expiry":    `{"access_token":"a","token_type":"Bearer","expires_in":86401}`,
		"float expiry":   `{"access_token":"a","token_type":"Bearer","expires_in":1.5}`,
		"token number":   `{"access_token":5,"token_type":"Bearer"}`,
		"too big":        `{"access_token":"a","token_type":"Bearer","x":"` + strings.Repeat("b", 70000) + `"}`,
	}
	for name, body := range cases {
		e := newEndpoint(t)
		e.body = body
		_, err := Fetch(context.Background(), http.DefaultClient, e.cfg())
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Kind != KindInvalid {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	e := newEndpoint(t)
	e.body = `{"access_token":"a","token_type":"bearer"}`
	if tok, err := Fetch(context.Background(), http.DefaultClient, e.cfg()); err != nil || tok.ExpiresIn != 60*time.Second {
		t.Errorf("default expiry: %+v %v", tok, err)
	}
}

func TestUnreachableEndpointKeepsTheTransportError(t *testing.T) {
	e := newEndpoint(t)
	cfg := e.cfg()
	e.srv.Close()
	_, err := Fetch(context.Background(), http.DefaultClient, cfg)
	var fe *FetchError
	if !errors.As(err, &fe) || fe.Kind != KindRequest || fe.Unwrap() == nil {
		t.Fatalf("err = %#v", err)
	}
}
