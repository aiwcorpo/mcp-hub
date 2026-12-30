package oauth_test

import (
	"errors"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/oauth"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

func TestCheckIssuer(t *testing.T) {
	const stored = "https://as.test"
	srv := func(issuer string, announced bool) store.Server {
		return store.Server{OAuth: store.OAuth{Issuer: issuer, IssParameterSupported: announced}}
	}
	cases := []struct {
		name    string
		srv     store.Server
		iss     string
		present bool
		want    error
	}{
		{"correct", srv(stored, true), stored, true, nil},
		{"correct, not announced", srv(stored, false), stored, true, nil},
		{"wrong", srv(stored, true), "https://evil.test", true, oauth.ErrIssuerMismatch},
		{"wrong, not announced", srv(stored, false), "https://evil.test", true, oauth.ErrIssuerMismatch},
		{"differs only by a trailing slash", srv(stored, false), stored + "/", true, oauth.ErrIssuerMismatch},
		{"empty value present", srv(stored, false), "", true, oauth.ErrIssuerMismatch},
		{"missing but announced", srv(stored, true), "", false, oauth.ErrIssuerMissing},
		{"missing, announced, no stored issuer", srv("", true), "", false, oauth.ErrIssuerMismatch},
		{"missing, not announced", srv(stored, false), "", false, nil},
		{"present, nothing stored", srv("", false), "https://anything.test", true, nil},
		{"present, nothing stored, announced", srv("", true), "https://anything.test", true, oauth.ErrIssuerMismatch},
		{"empty value present, nothing stored", srv("", false), "", true, oauth.ErrIssuerMismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := oauth.CheckIssuer(c.srv, c.iss, c.present); !errors.Is(got, c.want) {
				t.Fatalf("CheckIssuer = %v, want %v", got, c.want)
			}
		})
	}
}

func TestRedirectURLIsPerServer(t *testing.T) {
	s := &oauth.Service{PublicURL: "https://hub.test"}
	if got := s.RedirectURL("ossys"); got != "https://hub.test/oauth/callback/ossys" {
		t.Fatalf("RedirectURL = %q", got)
	}
	if s.RedirectURL("a-b") == s.RedirectURL("a-c") {
		t.Fatal("two servers share a redirect URI")
	}
}
