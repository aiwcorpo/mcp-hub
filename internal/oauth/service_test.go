package oauth_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/aiwcorpo/mcp-hub/e2e/oauthstub"
	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/oauth"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
	"github.com/aiwcorpo/mcp-hub/internal/vault"
)

const redirectBase = "https://hub.test/oauth/callback/"

type fixture struct {
	svc   *oauth.Service
	stub  *oauthstub.Stub
	srv   store.Server
	clock *time.Time
}

func newFixture(t *testing.T, expiresIn int) *fixture {
	t.Helper()
	stub := oauthstub.New(oauthstub.Config{ClientID: "c", ClientSecret: "s", RedirectURI: redirectBase + "sys", ExpiresIn: expiresIn})
	as := httptest.NewServer(stub)
	t.Cleanup(as.Close)
	st := memory.New()
	creds := &credentials.Service{Store: st, Vault: vault.NewMemory()}
	srv := store.Server{
		ID: "sys", DisplayName: "Sys", URL: as.URL + "/mcp", CredentialKind: store.KindOAuth,
		OAuth: store.OAuth{AuthorizationURL: as.URL + "/authorize", TokenURL: as.URL + "/token", ClientID: "c"},
	}
	if _, err := st.CreateServer(t.Context(), srv, store.AdminEntry{}); err != nil {
		t.Fatal(err)
	}
	if err := creds.PutOAuthClientSecret(t.Context(), srv, "s"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	f := &fixture{stub: stub, srv: srv, clock: &now}
	f.svc = &oauth.Service{
		Creds: creds, HTTP: as.Client(), PublicURL: "https://hub.test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return *f.clock },
	}
	return f
}

// connect plays the browser: authorize at the stub, take the code from the
// redirect, hand it to the service.
func (f *fixture) connect(t *testing.T, user string) {
	t.Helper()
	u, err := f.svc.Begin(t.Context(), f.srv, user, "session-1")
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := resp.Location()
	flow, err := f.svc.TakeFlow(loc.Query().Get("state"), user, "session-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Exchange(t.Context(), flow, loc.Query().Get("code")); err != nil {
		t.Fatal(err)
	}
}

func TestParallelCallsShareOneRefresh(t *testing.T) {
	f := newFixture(t, 600)
	f.connect(t, "u1")
	*f.clock = f.clock.Add(11 * time.Minute)

	var wg sync.WaitGroup
	tokens := make([]string, 20)
	for i := range tokens {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := f.svc.AccessToken(t.Context(), f.srv, "u1")
			if err != nil {
				t.Error(err)
			}
			tokens[i] = tok
		}()
	}
	wg.Wait()
	if got := f.stub.Stats().RefreshGrants; got != 1 {
		t.Fatalf("refresh grants = %d, want 1 for 20 parallel callers", got)
	}
	for _, tok := range tokens {
		if tok == "" || tok != tokens[0] {
			t.Fatalf("callers got different tokens: %v", tokens)
		}
	}
	// A caller that arrives after the refresh finished must get the new token.
	if tok, err := f.svc.AccessToken(t.Context(), f.srv, "u1"); err != nil || tok != tokens[0] {
		t.Fatalf("later caller = %q, %v", tok, err)
	}
	if got := f.stub.Stats().RefreshGrants; got != 1 {
		t.Fatalf("refresh grants after a later call = %d, want 1", got)
	}
}

func TestShortLivedTokenIsRefreshedBeforeItExpires(t *testing.T) {
	f := newFixture(t, 30)
	f.connect(t, "u1")
	first, err := f.svc.AccessToken(t.Context(), f.srv, "u1")
	if err != nil {
		t.Fatal(err)
	}
	*f.clock = f.clock.Add(25 * time.Second)
	second, err := f.svc.AccessToken(t.Context(), f.srv, "u1")
	if err != nil || second == first {
		t.Fatalf("token after 25 of 30 s = %q (first %q), err %v", second, first, err)
	}
}

func TestUnknownUserIsNotConnected(t *testing.T) {
	f := newFixture(t, 600)
	if _, err := f.svc.AccessToken(t.Context(), f.srv, "nobody"); err != credentials.ErrNotConnected {
		t.Fatalf("err = %v", err)
	}
}

func TestPublicClientSendsNoSecret(t *testing.T) {
	stub := oauthstub.New(oauthstub.Config{ClientID: "pub", RedirectURI: redirectBase + "pub"})
	as := httptest.NewServer(stub)
	t.Cleanup(as.Close)
	st := memory.New()
	creds := &credentials.Service{Store: st, Vault: vault.NewMemory()}
	srv := store.Server{ID: "pub", DisplayName: "P", URL: as.URL + "/mcp", CredentialKind: store.KindOAuth,
		OAuth: store.OAuth{AuthorizationURL: as.URL + "/authorize", TokenURL: as.URL + "/token", ClientID: "pub"}}
	if _, err := st.CreateServer(t.Context(), srv, store.AdminEntry{}); err != nil {
		t.Fatal(err)
	}
	f := &fixture{stub: stub, srv: srv, clock: new(time.Time)}
	*f.clock = time.Now()
	f.svc = &oauth.Service{Creds: creds, HTTP: as.Client(), PublicURL: "https://hub.test", Now: func() time.Time { return *f.clock }}
	f.connect(t, "u1")
	if len(stub.TokenRequests()) != 1 || stub.TokenRequests()[0].Get("client_id") != "pub" {
		t.Fatalf("token requests = %v", stub.TokenRequests())
	}
}

// hookTransport runs before once on the first request to the token endpoint,
// standing in for an administrator or a user acting while a refresh is in flight.
type hookTransport struct {
	base   http.RoundTripper
	before func()
	once   sync.Once
}

func (h *hookTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/token" {
		h.once.Do(h.before)
	}
	return h.base.RoundTrip(r)
}

func TestRefreshDoesNotRevive(t *testing.T) {
	cases := map[string]func(f *fixture) func(){
		"disconnect": func(f *fixture) func() {
			return func() { _ = f.svc.Creds.Delete(context.Background(), "u1", "sys") }
		},
		"origin change without deletion": func(f *fixture) func() {
			return func() {
				moved := f.srv
				moved.URL = "https://elsewhere.test/mcp"
				_, _ = f.svc.Creds.Store.UpdateServer(context.Background(), moved, store.AdminEntry{})
			}
		},
		"origin change": func(f *fixture) func() {
			return func() {
				_ = f.svc.Creds.DeleteAllForServer(context.Background(), "sys")
				moved := f.srv
				moved.URL = "https://elsewhere.test/mcp"
				_, _ = f.svc.Creds.Store.UpdateServer(context.Background(), moved, store.AdminEntry{})
			}
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, 600)
			f.connect(t, "u1")
			*f.clock = f.clock.Add(11 * time.Minute)
			f.svc.HTTP = &http.Client{Transport: &hookTransport{base: f.svc.HTTP.Transport, before: mk(f)}}
			if _, err := f.svc.AccessToken(t.Context(), f.srv, "u1"); err == nil {
				t.Fatal("a refresh that lost its connection returned a token")
			}
			if _, err := f.svc.Creds.GetOAuthToken(t.Context(), "u1", f.srv); err != credentials.ErrNotConnected {
				t.Fatalf("connection after the refresh: %v", err)
			}
		})
	}
}
