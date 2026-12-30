package config

import (
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// base is the smallest valid environment: the dependencies without an IdP.
func base(extra map[string]string) map[string]string {
	m := map[string]string{
		"MCP_HUB_DATABASE_URL":       "postgres://u@db/app",
		"MCP_HUB_BAO_ADDR":           "http://bao:8200",
		"MCP_HUB_BAO_ROLE_ID_FILE":   "/s/role",
		"MCP_HUB_BAO_SECRET_ID_FILE": "/s/secret",
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(base(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8443" || c.AllowPlainHTTPUpstream || c.LogLevel != slog.LevelInfo || c.LogRetentionDays != 90 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if c.OIDC.Enabled() || c.OIDC.GroupsClaim != "groups" || c.OIDC.GroupPrefix != "mcp-" || c.Bao.Mount != "mcp-hub" {
		t.Fatalf("unexpected OIDC or OpenBao defaults: %+v %+v", c.OIDC, c.Bao)
	}
}

func TestLoadOIDC(t *testing.T) {
	c, err := Load(env(base(map[string]string{
		"MCP_HUB_PUBLIC_URL":         "https://hub.corp.test/",
		"MCP_HUB_OIDC_ISSUER":        "https://idp.corp.test/realm/",
		"MCP_HUB_OIDC_CLIENT_ID":     "portal",
		"MCP_HUB_OIDC_CLIENT_SECRET": "s",
	})))
	if err != nil {
		t.Fatal(err)
	}
	if !c.OIDC.Enabled() || c.OIDC.Issuer != "https://idp.corp.test/realm/" || c.OIDC.Audience != "portal" || c.PublicURL != "https://hub.corp.test" ||
		c.OIDC.PublicClientID != "mcp-hub-cli" {
		t.Fatalf("oidc = %+v, public = %q", c.OIDC, c.PublicURL)
	}

	c, err = Load(env(base(map[string]string{
		"MCP_HUB_PUBLIC_URL": "https://hub.corp.test", "MCP_HUB_OIDC_ISSUER": "https://i.test", "MCP_HUB_OIDC_CLIENT_ID": "p",
		"MCP_HUB_OIDC_CLIENT_SECRET": "s", "MCP_HUB_OIDC_AUDIENCE": "mcp-hub", "MCP_HUB_GROUPS_CLAIM": "roles", "MCP_HUB_GROUP_PREFIX": "x-",
		"MCP_HUB_OIDC_PUBLIC_CLIENT_ID": "ai-clients",
	})))
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDC.Audience != "mcp-hub" || c.OIDC.GroupsClaim != "roles" || c.OIDC.GroupPrefix != "x-" || c.OIDC.PublicClientID != "ai-clients" {
		t.Fatalf("oidc = %+v", c.OIDC)
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]struct {
		env  map[string]string
		want string
	}{
		"cert without key":     {base(map[string]string{"MCP_HUB_TLS_CERT": "/c"}), "together"},
		"public url not https": {base(map[string]string{"MCP_HUB_PUBLIC_URL": "http://h"}), "https origin"},
		"bad bool":             {base(map[string]string{"MCP_HUB_ALLOW_PLAIN_HTTP_UPSTREAM": "maybe"}), "ALLOW_PLAIN"},
		"bad level":            {base(map[string]string{"MCP_HUB_LOG_LEVEL": "loud"}), "LOG_LEVEL"},
		"bad retention":        {base(map[string]string{"MCP_HUB_LOG_RETENTION_DAYS": "0"}), "RETENTION"},
		"bad proxy":            {base(map[string]string{"MCP_HUB_IDP_PROXY_URL": "keycloak"}), "IDP_PROXY"},
		"no database":          {map[string]string{"MCP_HUB_BAO_ADDR": "x", "MCP_HUB_BAO_ROLE_ID_FILE": "x", "MCP_HUB_BAO_SECRET_ID_FILE": "x"}, "MCP_HUB_DATABASE_URL is required"},
		"no bao":               {map[string]string{"MCP_HUB_DATABASE_URL": "x"}, "MCP_HUB_BAO_ADDR is required"},
		"issuer without client": {base(map[string]string{"MCP_HUB_OIDC_ISSUER": "https://i.test", "MCP_HUB_PUBLIC_URL": "https://h.test"}),
			"MCP_HUB_OIDC_CLIENT_ID is required"},
		"issuer without public url": {base(map[string]string{"MCP_HUB_OIDC_ISSUER": "https://i.test", "MCP_HUB_OIDC_CLIENT_ID": "a", "MCP_HUB_OIDC_CLIENT_SECRET": "b"}),
			"MCP_HUB_PUBLIC_URL is required"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(env(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestDatabaseDSN(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte("p@ss/word\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(env(base(map[string]string{"MCP_HUB_DATABASE_URL": "postgres://mcp_hub@postgres:5432/mcp_hub", "MCP_HUB_DATABASE_PASSWORD_FILE": pw})))
	if err != nil {
		t.Fatal(err)
	}
	dsn, err := c.DatabaseDSN()
	if err != nil || dsn != "postgres://mcp_hub:p%40ss%2Fword@postgres:5432/mcp_hub" {
		t.Fatalf("dsn = %q, %v", dsn, err)
	}

	c.DatabaseURL = "postgres://u:given@h/d"
	if dsn, _ := c.DatabaseDSN(); dsn != c.DatabaseURL {
		t.Fatalf("a password in the URL was replaced: %q", dsn)
	}
	c.DatabasePasswordFile = filepath.Join(t.TempDir(), "absent")
	c.DatabaseURL = "postgres://u@h/d"
	if _, err := c.DatabaseDSN(); err == nil {
		t.Fatal("missing password file was not reported")
	}
}

func TestRootCAs(t *testing.T) {
	c, err := Load(env(base(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if pool, err := c.RootCAs(); pool != nil || err != nil {
		t.Fatalf("without MCP_HUB_EXTRA_CA_FILE: pool = %v, err = %v", pool, err)
	}

	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	leaf := srv.Certificate()
	if _, err := leaf.Verify(x509.VerifyOptions{}); err == nil {
		t.Fatal("the test certificate is trusted by the system roots already")
	}
	dir := t.TempDir()
	bundle := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(env(base(map[string]string{"MCP_HUB_EXTRA_CA_FILE": bundle})))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := c.RootCAs()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("the extra CA is not trusted: %v", err)
	}

	notPEM := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{notPEM, filepath.Join(dir, "absent.pem")} {
		c.ExtraCAFile = f
		if _, err := c.RootCAs(); err == nil || !strings.Contains(err.Error(), "MCP_HUB_EXTRA_CA_FILE") {
			t.Fatalf("%s: err = %v", f, err)
		}
	}
}

func TestLoadUpstreamAllow(t *testing.T) {
	c, err := Load(env(base(map[string]string{"MCP_HUB_UPSTREAM_ALLOW": " sample, 10.1.0.0/16 ,,::1/128"})))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.UpstreamAllow, "|"); got != "sample|10.1.0.0/16|::1/128" {
		t.Errorf("UpstreamAllow = %q", got)
	}
	if _, err := Load(env(base(map[string]string{"MCP_HUB_UPSTREAM_ALLOW": "10.0.0.0/99"}))); err == nil || !strings.Contains(err.Error(), "MCP_HUB_UPSTREAM_ALLOW") {
		t.Errorf("bad entry: %v", err)
	}
}
