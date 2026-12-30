package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseChallenge(t *testing.T) {
	cases := map[string]map[string]string{
		`Bearer resource_metadata="https://x.test/.well-known/oauth-protected-resource", scope="a b"`: {
			"resource_metadata": "https://x.test/.well-known/oauth-protected-resource", "scope": "a b",
		},
		`Bearer realm="a,b", error=invalid_token`: {"realm": "a,b", "error": "invalid_token"},
		`Bearer`:                               {},
		`Bearer scope="quoted \"inner\" text"`: {"scope": `quoted "inner" text`},
		`Bearer ===, resource_metadata=https://r.test`:  {},
		"Bearer \f=x, resource_metadata=https://r.test": {},
	}
	for in, want := range cases {
		got := parseChallenge(in)
		if len(got) != len(want) {
			t.Errorf("%q: got %v, want %v", in, got, want)
			continue
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%q: %s = %q, want %q", in, k, got[k], v)
			}
		}
	}
}

// metadataServer serves a resource at /mcp and its authorization server on one host.
type metadataServer struct {
	challenge     string
	resource      string
	issuer        string
	asDoc         map[string]any
	oidcOnly      bool
	prmAtRoot     bool
	status        int
	noResourceHdr bool
}

func (m *metadataServer) handler(t *testing.T) (*httptest.Server, *Discoverer) {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if m.status != 0 {
			w.WriteHeader(m.status)
			return
		}
		if !m.noResourceHdr {
			w.Header().Add("WWW-Authenticate", `Bearer resource_metadata="`+srv.URL+`/.well-known/oauth-protected-resource/mcp"`)
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	prm := func(w http.ResponseWriter, _ *http.Request) {
		resource := m.resource
		if resource == "" && m.prmAtRoot {
			resource = srv.URL
		} else if resource == "" {
			resource = srv.URL + "/mcp"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"resource": resource, "authorization_servers": []string{srv.URL}, "scopes_supported": []string{"mcp.read"}})
	}
	if m.prmAtRoot {
		mux.HandleFunc("/.well-known/oauth-protected-resource", prm)
	} else {
		mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", prm)
	}
	as := func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token"}
		for k, v := range m.asDoc {
			if v == nil {
				delete(doc, k)
			} else {
				doc[k] = v
			}
		}
		_ = json.NewEncoder(w).Encode(doc)
	}
	if m.oidcOnly {
		mux.HandleFunc("/.well-known/openid-configuration", as)
	} else {
		mux.HandleFunc("/.well-known/oauth-authorization-server", as)
	}
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &Discoverer{HTTP: srv.Client(), AllowPlainHTTP: true}
}

func TestDiscover(t *testing.T) {
	srv, d := (&metadataServer{}).handler(t)
	got, err := d.Discover(context.Background(), srv.URL+"/mcp")
	if err != nil {
		t.Fatal(err)
	}
	if got.AuthorizationURL != srv.URL+"/authorize" || got.TokenURL != srv.URL+"/token" || got.Issuer != srv.URL ||
		got.Resource != srv.URL+"/mcp" || len(got.Scopes) != 1 || got.Scopes[0] != "mcp.read" {
		t.Fatalf("discovery = %+v", got)
	}
}

func TestDiscoverFallbacks(t *testing.T) {
	t.Run("no resource_metadata in the challenge", func(t *testing.T) {
		srv, d := (&metadataServer{noResourceHdr: true}).handler(t)
		if got, err := d.Discover(context.Background(), srv.URL+"/mcp"); err != nil || got.TokenURL == "" {
			t.Fatalf("%+v, %v", got, err)
		}
	})
	t.Run("metadata at the root of the host", func(t *testing.T) {
		srv, d := (&metadataServer{noResourceHdr: true, prmAtRoot: true}).handler(t)
		if got, err := d.Discover(context.Background(), srv.URL+"/mcp"); err != nil || got.TokenURL == "" {
			t.Fatalf("%+v, %v", got, err)
		}
	})
	t.Run("OpenID Connect document only", func(t *testing.T) {
		srv, d := (&metadataServer{oidcOnly: true}).handler(t)
		if got, err := d.Discover(context.Background(), srv.URL+"/mcp"); err != nil || got.TokenURL == "" {
			t.Fatalf("%+v, %v", got, err)
		}
	})
}

func TestDiscoverRefusals(t *testing.T) {
	cases := map[string]struct {
		m    metadataServer
		want string
	}{
		"server does not ask for credentials": {metadataServer{status: http.StatusOK}, "answered 200"},
		"metadata of another resource":        {metadataServer{resource: "https://other.test/mcp"}, "another resource"},
		"issuer mismatch":                     {metadataServer{asDoc: map[string]any{"issuer": "https://evil.test"}}, "names the issuer"},
		"no token endpoint":                   {metadataServer{asDoc: map[string]any{"token_endpoint": nil}}, "token_endpoint"},
		"no S256":                             {metadataServer{asDoc: map[string]any{"code_challenge_methods_supported": []string{"plain"}}}, "S256"},
		"insecure endpoint":                   {metadataServer{asDoc: map[string]any{"token_endpoint": "ftp://x.test/token"}}, "token_endpoint"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, d := tc.m.handler(t)
			_, err := d.Discover(context.Background(), srv.URL+"/mcp")
			var de *DiscoveryError
			if !errors.As(err, &de) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a DiscoveryError containing %q", err, tc.want)
			}
		})
	}
}

func TestDiscoverRequiresHTTPSUnlessAllowed(t *testing.T) {
	srv, d := (&metadataServer{}).handler(t)
	d.AllowPlainHTTP = false
	if _, err := d.Discover(context.Background(), srv.URL+"/mcp"); err == nil {
		t.Fatal("discovery over plain http was allowed")
	}
}
