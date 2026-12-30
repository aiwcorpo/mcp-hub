package access

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/aiwcorpo/mcp-hub/internal/config"
)

func TestRoleFor(t *testing.T) {
	p := NewPrincipal("s", "hub-reader", "", "", []string{"mcp-sample-read", "mcp-sample-write", "/mcp-other-destructive", "unrelated", "mcp-admin"}, "mcp-")
	cases := map[string]Role{"sample": RoleWrite, "other": RoleDestructive, "missing": RoleNone}
	for id, want := range cases {
		if got := p.RoleFor(id); got != want {
			t.Errorf("RoleFor(%s) = %v, want %v", id, got, want)
		}
	}
	if len(p.Groups) != 4 {
		t.Errorf("groups kept = %v", p.Groups)
	}
	if !p.IsAdmin() {
		t.Error("mcp-admin did not make an administrator")
	}
	if p.RoleFor("admin") != RoleNone {
		t.Error("the admin group must not read as a role on a server called admin")
	}
}

func TestServerIDWithHyphenDoesNotLeakRoles(t *testing.T) {
	p := NewPrincipal("s", "x", "", "", []string{"mcp-a-write-read"}, "mcp-")
	if p.RoleFor("a") != RoleNone || p.RoleFor("a-write") != RoleRead {
		t.Fatalf("roles: a=%v a-write=%v", p.RoleFor("a"), p.RoleFor("a-write"))
	}
}

func TestLocalAdminHasNoRole(t *testing.T) {
	p := NewLocalAdmin("admin", "mcp-")
	if !p.IsAdmin() || p.RoleFor("sample") != RoleNone {
		t.Fatal("local admin must administer and hold no server role")
	}
}

type fakeIdP struct {
	srv     *httptest.Server
	key     *rsa.PrivateKey
	signer  jose.Signer
	down    atomic.Bool
	hits    atomic.Int32
	issuer  string
	altBase string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, signer: signer}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if f.down.Load() {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.issuer,
			"authorization_endpoint":                f.srv.URL + "/auth",
			"token_endpoint":                        f.srv.URL + "/token",
			"jwks_uri":                              f.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	f.issuer = f.srv.URL
	return f
}

func (f *fakeIdP) token(t *testing.T, mutate func(*jwt.Claims, map[string]any)) string {
	t.Helper()
	std := jwt.Claims{
		Issuer:   f.issuer,
		Subject:  "user-1",
		Audience: jwt.Audience{"mcp-hub"},
		Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(time.Now()),
	}
	extra := map[string]any{
		"preferred_username": "hub-reader",
		"email":              "hub-reader@corp.test",
		"groups":             []string{"mcp-sample-read", "finance", "mcp-admin"},
	}
	if mutate != nil {
		mutate(&std, extra)
	}
	raw, err := jwt.Signed(f.signer).Claims(std).Claims(extra).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newIdP(f *fakeIdP) *IdP {
	return NewIdP(config.OIDC{Issuer: f.issuer, ClientID: "portal", Audience: "mcp-hub", GroupsClaim: "groups", GroupPrefix: "mcp-"}, "https://hub.test")
}

func TestVerifyAccessToken(t *testing.T) {
	f := newFakeIdP(t)
	idp := newIdP(f)
	ctx := context.Background()

	p, err := idp.VerifyAccessToken(ctx, f.token(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if p.Subject != "user-1" || p.Username != "hub-reader" || p.RoleFor("sample") != RoleRead || !p.IsAdmin() {
		t.Fatalf("principal = %+v", p)
	}
	for _, g := range p.Groups {
		if g == "finance" {
			t.Fatal("a group without the prefix was kept")
		}
	}

	refused := map[string]func(*jwt.Claims, map[string]any){
		"expired":        func(c *jwt.Claims, _ map[string]any) { c.Expiry = jwt.NewNumericDate(time.Now().Add(-time.Hour)) },
		"wrong audience": func(c *jwt.Claims, _ map[string]any) { c.Audience = jwt.Audience{"someone-else"} },
		"wrong issuer":   func(c *jwt.Claims, _ map[string]any) { c.Issuer = "https://evil.test" },
		"id token":       func(_ *jwt.Claims, e map[string]any) { e["typ"] = "ID" },
	}
	for name, mutate := range refused {
		_, err := idp.VerifyAccessToken(ctx, f.token(t, mutate))
		if !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: err = %v, want ErrInvalidToken", name, err)
		}
	}

	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: other, KeyID: "k1"}}, nil)
	raw, _ := jwt.Signed(forged).Claims(jwt.Claims{Issuer: f.issuer, Subject: "x", Audience: jwt.Audience{"mcp-hub"}, Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour))}).Serialize()
	if _, err := idp.VerifyAccessToken(ctx, raw); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("forged signature: err = %v", err)
	}
	if _, err := idp.VerifyAccessToken(ctx, "not-a-jwt"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("garbage: err = %v", err)
	}
}

func TestDiscoveryRetriesAfterProviderComesUp(t *testing.T) {
	f := newFakeIdP(t)
	f.down.Store(true)
	idp := newIdP(f)
	ctx := context.Background()

	if err := idp.Ready(ctx); err == nil {
		t.Fatal("ready while the provider is down")
	}
	_ = idp.Ready(ctx)
	if f.hits.Load() != 1 {
		t.Fatalf("discovery hit %d times inside the back-off window", f.hits.Load())
	}

	f.down.Store(false)
	idp.mu.Lock()
	idp.lastError = time.Now().Add(-time.Minute)
	idp.mu.Unlock()
	if err := idp.Ready(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoveryURLRequiresMatchingIssuer(t *testing.T) {
	f := newFakeIdP(t)
	f.issuer = "https://public.test/realms/x"
	idp := NewIdP(config.OIDC{Issuer: "https://other.test/realms/x", DiscoveryURL: f.srv.URL, ClientID: "portal", Audience: "mcp-hub", GroupsClaim: "groups", GroupPrefix: "mcp-"}, "https://hub.test")
	if err := idp.Ready(context.Background()); err == nil {
		t.Fatal("a discovery document with another issuer was accepted")
	}

	idp = NewIdP(config.OIDC{Issuer: f.issuer, DiscoveryURL: f.srv.URL, ClientID: "portal", Audience: "mcp-hub", GroupsClaim: "groups", GroupPrefix: "mcp-"}, "https://hub.test")
	if err := idp.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := idp.VerifyAccessToken(context.Background(), f.token(t, nil)); err != nil {
		t.Fatal(err)
	}
}

func TestProviderWithPrivateCA(t *testing.T) {
	f := newFakeIdP(t)
	tlsSrv := httptest.NewTLSServer(f.srv.Config.Handler)
	defer tlsSrv.Close()
	f.issuer = tlsSrv.URL
	cfg := config.OIDC{Issuer: f.issuer, ClientID: "portal", Audience: "mcp-hub", GroupsClaim: "groups", GroupPrefix: "mcp-"}

	if err := NewIdP(cfg, "https://hub.test").Ready(context.Background()); err == nil {
		t.Fatal("a provider with a certificate outside the system roots was trusted")
	}

	idp := NewIdP(cfg, "https://hub.test")
	idp.HTTP = tlsSrv.Client()
	if err := idp.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := idp.VerifyAccessToken(context.Background(), f.token(t, nil)); err != nil {
		t.Fatal(err)
	}
}

// Auth0 and authentik name an issuer that ends in a slash, and OpenID Connect
// compares issuers as exact strings.
func TestIssuerWithTrailingSlash(t *testing.T) {
	f := newFakeIdP(t)
	f.issuer = f.srv.URL + "/"
	env := map[string]string{
		"MCP_HUB_DATABASE_URL": "postgres://u@db/app", "MCP_HUB_BAO_ADDR": "http://bao:8200",
		"MCP_HUB_BAO_ROLE_ID_FILE": "/s/role", "MCP_HUB_BAO_SECRET_ID_FILE": "/s/secret",
		"MCP_HUB_PUBLIC_URL": "https://hub.test", "MCP_HUB_OIDC_ISSUER": f.issuer,
		"MCP_HUB_OIDC_CLIENT_ID": "portal", "MCP_HUB_OIDC_CLIENT_SECRET": "s", "MCP_HUB_OIDC_AUDIENCE": "mcp-hub",
	}
	for _, discoveryURL := range []string{"", f.srv.URL} {
		env["MCP_HUB_OIDC_DISCOVERY_URL"] = discoveryURL
		cfg, err := config.Load(func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewIdP(cfg.OIDC, cfg.PublicURL).VerifyAccessToken(context.Background(), f.token(t, nil)); err != nil {
			t.Errorf("discovery URL %q: %v", discoveryURL, err)
		}
	}
}
