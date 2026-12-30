package credentials

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

func oauthServer() store.Server {
	return store.Server{
		ID: "sys", DisplayName: "Sys", URL: "https://Sys.test:8443/mcp", CredentialKind: store.KindOAuth, CreatedBy: "u",
		OAuth: store.OAuth{AuthorizationURL: "https://as.test/authorize", TokenURL: "https://as.test/token", ClientID: "hub"},
	}
}

func interServer() store.Server {
	srv := patServer("gw")
	srv.Intermediary = store.Intermediary{TokenURL: "https://gw.test/token", ClientID: "hub-client"}
	return srv
}

func current(t *testing.T, st store.Store, id string) store.Server {
	t.Helper()
	srv, err := st.GetServer(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func edit(t *testing.T, st store.Store, srv store.Server, change func(*store.Server)) {
	t.Helper()
	change(&srv)
	if _, err := st.UpdateServer(context.Background(), srv, store.AdminEntry{}); err != nil {
		t.Fatal(err)
	}
}

func TestOriginIsLowercasedSchemeHostAndPort(t *testing.T) {
	for in, want := range map[string]string{
		"https://Sys.test:8443/mcp?x=1": "https://sys.test:8443",
		"HTTP://Example.TEST/a/b":       "http://example.test",
		"https://sys.test/mcp":          "https://sys.test",
	} {
		if got := Origin(in); got != want {
			t.Errorf("Origin(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPATBindingMismatchOnRead(t *testing.T) {
	cases := map[string]func(*store.Server){
		"origin host":   func(s *store.Server) { s.URL = "https://elsewhere.test" },
		"origin port":   func(s *store.Server) { s.URL = "https://x.test:8443" },
		"origin scheme": func(s *store.Server) { s.URL = "http://x.test" },
		"kind": func(s *store.Server) {
			s.CredentialKind = store.KindOAuth
			s.OAuth = store.OAuth{TokenURL: "https://as.test/t", AuthorizationURL: "https://as.test/a", ClientID: "c"}
		},
		"kind none": func(s *store.Server) { s.CredentialKind = store.KindNone },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s, v, st := newService(t)
			ctx := context.Background()
			if err := s.PutPAT(ctx, "u1", patServer("sample"), "secret-pat"); err != nil {
				t.Fatal(err)
			}
			edit(t, st, patServer("sample"), change)

			if _, err := s.GetPAT(ctx, "u1", current(t, st, "sample")); !errors.Is(err, ErrNotConnected) {
				t.Fatalf("GetPAT after the change = %v", err)
			}
			if _, err := st.GetCredentialRef(ctx, "u1", "sample"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("reference kept: %v", err)
			}
			if len(v.Paths()) != 0 {
				t.Fatalf("secret kept: %v", v.Paths())
			}
		})
	}
}

func TestPATBindingSurvivesEditsThatKeepTheOrigin(t *testing.T) {
	s, _, st := newService(t)
	ctx := context.Background()
	if err := s.PutPAT(ctx, "u1", patServer("sample"), "secret-pat"); err != nil {
		t.Fatal(err)
	}
	edit(t, st, patServer("sample"), func(srv *store.Server) { srv.URL = "HTTPS://X.test/other/path"; srv.DisplayName = "Renamed" })
	if got, err := s.GetPAT(ctx, "u1", current(t, st, "sample")); err != nil || got != "secret-pat" {
		t.Fatalf("GetPAT = %q, %v", got, err)
	}
}

func TestStatusAndConnectionsDropMismatchedCredentials(t *testing.T) {
	s, _, st := newService(t)
	ctx := context.Background()
	for _, id := range []string{"sample", "other"} {
		if err := s.PutPAT(ctx, "u1", patServer(id), "t-"+id); err != nil {
			t.Fatal(err)
		}
	}
	edit(t, st, patServer("other"), func(srv *store.Server) { srv.URL = "https://elsewhere.test" })

	refs, err := s.Connections(ctx, "u1")
	if err != nil || len(refs) != 1 || refs[0].ServerID != "sample" {
		t.Fatalf("Connections = %+v, %v", refs, err)
	}
	if _, err := s.Status(ctx, "u1", "other"); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Status of the moved server = %v", err)
	}
	if _, err := s.Status(ctx, "u1", "sample"); err != nil {
		t.Fatalf("Status of the intact server = %v", err)
	}
}

func TestLegacyCredentialWithoutBindingIsRemoved(t *testing.T) {
	s, v, st := newService(t)
	ctx := context.Background()
	p := path("sample", "u1")
	if err := v.Put(ctx, p, map[string]string{patField: "old"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCredentialRef(ctx, store.CredentialRef{UserSub: "u1", ServerID: "sample", Kind: store.KindPAT, VaultPath: p}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPAT(ctx, "u1", patServer("sample")); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("GetPAT of an unbound token = %v", err)
	}
	if len(v.Paths()) != 0 {
		t.Fatalf("unbound token kept: %v", v.Paths())
	}
}

func TestOAuthTokenBindingMismatchOnRead(t *testing.T) {
	cases := map[string]func(*store.Server){
		"origin":    func(s *store.Server) { s.URL = "https://elsewhere.test/mcp" },
		"client id": func(s *store.Server) { s.OAuth.ClientID = "another" },
		"token url": func(s *store.Server) { s.OAuth.TokenURL = "https://other-as.test/token" },
		"kind":      func(s *store.Server) { s.CredentialKind = store.KindPAT; s.OAuth = store.OAuth{} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s, v, st := newService(t)
			ctx := context.Background()
			srv := oauthServer()
			if _, err := st.CreateServer(ctx, srv, store.AdminEntry{}); err != nil {
				t.Fatal(err)
			}
			if err := s.PutOAuthToken(ctx, "u1", srv, OAuthToken{AccessToken: "at", RefreshToken: "rt"}); err != nil {
				t.Fatal(err)
			}
			if tok, err := s.GetOAuthToken(ctx, "u1", srv); err != nil || tok.AccessToken != "at" {
				t.Fatalf("before the change: %+v, %v", tok, err)
			}
			edit(t, st, srv, change)
			if _, err := s.GetOAuthToken(ctx, "u1", current(t, st, "sys")); !errors.Is(err, ErrNotConnected) {
				t.Fatalf("GetOAuthToken after the change = %v", err)
			}
			if _, err := st.GetCredentialRef(ctx, "u1", "sys"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("reference kept: %v", err)
			}
			for _, p := range v.Paths() {
				if strings.HasPrefix(p, "oauth/") {
					t.Fatalf("token kept at %s", p)
				}
			}
		})
	}
}

func TestIntermediarySecretRefusedAfterEndpointChange(t *testing.T) {
	cases := map[string]func(*store.Server){
		"token url": func(s *store.Server) { s.Intermediary.TokenURL = "https://attacker.test/token" },
		"client id": func(s *store.Server) { s.Intermediary.ClientID = "another" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s, _, st := newService(t)
			ctx := context.Background()
			srv := interServer()
			if _, err := st.CreateServer(ctx, srv, store.AdminEntry{}); err != nil {
				t.Fatal(err)
			}
			if err := s.PutIntermediarySecret(ctx, srv, "gw-secret"); err != nil {
				t.Fatal(err)
			}
			if got, err := s.GetIntermediarySecret(ctx, srv); err != nil || got != "gw-secret" {
				t.Fatalf("before the change: %q, %v", got, err)
			}
			edit(t, st, srv, change)
			if got, err := s.GetIntermediarySecret(ctx, current(t, st, "gw")); !errors.Is(err, ErrBindingMismatch) || got != "" {
				t.Fatalf("after the change: %q, %v", got, err)
			}
			// Saving the secret again for the new endpoint makes it usable.
			cur, _ := st.GetServer(ctx, "gw")
			if err := s.PutIntermediarySecret(ctx, cur, "new-secret"); err != nil {
				t.Fatal(err)
			}
			if got, err := s.GetIntermediarySecret(ctx, current(t, st, "gw")); err != nil || got != "new-secret" {
				t.Fatalf("after saving again: %q, %v", got, err)
			}
		})
	}
}

func TestIntermediarySecretWithoutBindingIsRefused(t *testing.T) {
	s, v, st := newService(t)
	ctx := context.Background()
	if _, err := st.CreateServer(ctx, interServer(), store.AdminEntry{}); err != nil {
		t.Fatal(err)
	}
	if err := v.Put(ctx, intermediaryPath("gw"), map[string]string{intermediarySecretField: "legacy"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetIntermediarySecret(ctx, current(t, st, "gw")); !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("GetIntermediarySecret of an unbound secret = %v", err)
	}
}

func TestOAuthClientSecretRefusedAfterClientChange(t *testing.T) {
	cases := map[string]func(*store.Server){
		"client id": func(s *store.Server) { s.OAuth.ClientID = "another" },
		"token url": func(s *store.Server) { s.OAuth.TokenURL = "https://attacker.test/token" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s, _, st := newService(t)
			ctx := context.Background()
			srv := oauthServer()
			if _, err := st.CreateServer(ctx, srv, store.AdminEntry{}); err != nil {
				t.Fatal(err)
			}
			if err := s.PutOAuthClientSecret(ctx, srv, "client-secret"); err != nil {
				t.Fatal(err)
			}
			if got, err := s.GetOAuthClientSecret(ctx, srv); err != nil || got != "client-secret" {
				t.Fatalf("before the change: %q, %v", got, err)
			}
			edit(t, st, srv, change)
			if got, err := s.GetOAuthClientSecret(ctx, current(t, st, "sys")); !errors.Is(err, ErrBindingMismatch) || got != "" {
				t.Fatalf("after the change: %q, %v", got, err)
			}
		})
	}
}

func TestStaleSnapshotNeverReceivesNewSecret(t *testing.T) {
	ctx := context.Background()

	t.Run("pat", func(t *testing.T) {
		s, v, st := newService(t)
		old := patServer("sample")
		edit(t, st, old, func(srv *store.Server) { srv.URL = "https://b.test" })
		moved := current(t, st, "sample")
		if err := s.PutPAT(ctx, "u1", moved, "token-for-b"); err != nil {
			t.Fatal(err)
		}
		if got, err := s.GetPAT(ctx, "u1", old); !errors.Is(err, ErrNotConnected) || got != "" {
			t.Fatalf("GetPAT with the old snapshot = %q, %v", got, err)
		}
		if len(v.Paths()) != 1 {
			t.Fatalf("the credential of the new origin was removed: %v", v.Paths())
		}
		if got, err := s.GetPAT(ctx, "u1", moved); err != nil || got != "token-for-b" {
			t.Fatalf("GetPAT with the new snapshot = %q, %v", got, err)
		}
	})

	t.Run("oauth token", func(t *testing.T) {
		s, _, st := newService(t)
		old := oauthServer()
		if _, err := st.CreateServer(ctx, old, store.AdminEntry{}); err != nil {
			t.Fatal(err)
		}
		edit(t, st, old, func(srv *store.Server) { srv.OAuth.TokenURL = "https://as2.test/token" })
		moved := current(t, st, "sys")
		if err := s.PutOAuthToken(ctx, "u1", moved, OAuthToken{AccessToken: "at"}); err != nil {
			t.Fatal(err)
		}
		if tok, err := s.GetOAuthToken(ctx, "u1", old); !errors.Is(err, ErrNotConnected) || tok.AccessToken != "" {
			t.Fatalf("GetOAuthToken with the old snapshot = %+v, %v", tok, err)
		}
	})

	t.Run("intermediary secret", func(t *testing.T) {
		s, _, st := newService(t)
		old := interServer()
		if _, err := st.CreateServer(ctx, old, store.AdminEntry{}); err != nil {
			t.Fatal(err)
		}
		edit(t, st, old, func(srv *store.Server) { srv.Intermediary.TokenURL = "https://gw2.test/token" })
		moved := current(t, st, "gw")
		if err := s.PutIntermediarySecret(ctx, moved, "gw2-secret"); err != nil {
			t.Fatal(err)
		}
		if got, err := s.GetIntermediarySecret(ctx, old); !errors.Is(err, ErrBindingMismatch) || got != "" {
			t.Fatalf("GetIntermediarySecret with the old snapshot = %q, %v", got, err)
		}
	})

	t.Run("oauth client secret", func(t *testing.T) {
		s, _, st := newService(t)
		old := oauthServer()
		if _, err := st.CreateServer(ctx, old, store.AdminEntry{}); err != nil {
			t.Fatal(err)
		}
		edit(t, st, old, func(srv *store.Server) { srv.OAuth.TokenURL = "https://as2.test/token" })
		moved := current(t, st, "sys")
		if err := s.PutOAuthClientSecret(ctx, moved, "secret-for-as2"); err != nil {
			t.Fatal(err)
		}
		if got, err := s.GetOAuthClientSecret(ctx, old); !errors.Is(err, ErrBindingMismatch) || got != "" {
			t.Fatalf("GetOAuthClientSecret with the old snapshot = %q, %v", got, err)
		}
	})
}

func TestIntermediarySecretRefusedAfterOriginMove(t *testing.T) {
	s, _, st := newService(t)
	ctx := context.Background()
	srv := interServer()
	if _, err := st.CreateServer(ctx, srv, store.AdminEntry{}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutIntermediarySecret(ctx, srv, "gw-secret"); err != nil {
		t.Fatal(err)
	}
	edit(t, st, srv, func(s *store.Server) { s.URL = "https://moved.test" })
	if got, err := s.GetIntermediarySecret(ctx, current(t, st, "gw")); !errors.Is(err, ErrBindingMismatch) || got != "" {
		t.Fatalf("after the origin move: %q, %v", got, err)
	}
}

func TestMismatchIsLoggedOncePerFinding(t *testing.T) {
	s, _, st := newService(t)
	var buf lockedBuffer
	s.Log = slog.New(slog.NewTextHandler(&buf, nil))
	ctx := context.Background()
	srv := interServer()
	if _, err := st.CreateServer(ctx, srv, store.AdminEntry{}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutIntermediarySecret(ctx, srv, "gw-secret"); err != nil {
		t.Fatal(err)
	}
	edit(t, st, srv, func(s *store.Server) { s.Intermediary.TokenURL = "https://attacker.test/token" })
	for range 5 {
		_, _ = s.GetIntermediarySecret(ctx, current(t, st, "gw"))
	}
	if n := strings.Count(buf.String(), "binding does not match"); n != 1 {
		t.Fatalf("logged %d times, want once: %s", n, buf.String())
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
