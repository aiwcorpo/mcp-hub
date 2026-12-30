// Package config reads the process configuration from environment variables.
package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/aiwcorpo/mcp-hub/internal/netguard"
)

// ServerIDPattern is the shape of a server id. Group names in the IdP are
// derived from it, so it cannot change after creation.
var ServerIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,30}$`)

// OIDC describes the identity provider. It is optional: without an issuer only
// the bootstrap admin can sign in to the portal and no AI client can call /mcp.
type OIDC struct {
	Issuer string
	// DiscoveryURL is where the discovery document is fetched when the issuer
	// is a public name that the app cannot reach itself (the idp profile).
	DiscoveryURL string
	ClientID     string
	ClientSecret string
	Audience     string
	// PublicClientID is the public client that AI clients sign in with. The
	// hub only shows it in the portal snippets: clients need it because the
	// hub does not register clients dynamically.
	PublicClientID string
	GroupsClaim    string
	GroupPrefix    string
}

// Enabled reports whether an identity provider is configured.
func (o OIDC) Enabled() bool { return o.Issuer != "" }

// Bao locates OpenBao and the AppRole credentials of the app.
type Bao struct {
	Addr         string
	RoleIDFile   string
	SecretIDFile string
	Mount        string
}

// Config is the configuration of the serve command.
type Config struct {
	Listen                 string
	PublicURL              string
	TLSCert                string
	TLSKey                 string
	AllowPlainHTTPUpstream bool
	// UpstreamAllow lists host names, addresses and networks that servers and
	// token endpoints may have in loopback, link-local or the networks of the
	// app itself, which are refused otherwise.
	UpstreamAllow []string
	// ExtraCAFile is a PEM bundle trusted in addition to the system roots for
	// every outbound TLS connection: servers, token endpoints and the IdP.
	ExtraCAFile string
	LogLevel    slog.Level
	DatabaseURL string
	// DatabasePasswordFile holds the password for DatabaseURL when the URL
	// itself carries none, so that the password stays out of the environment.
	DatabasePasswordFile string
	OIDC                 OIDC
	Bao                  Bao
	// BootstrapPasswordFile is the file written by init with the password of
	// the local bootstrap admin.
	BootstrapPasswordFile string
	// IdPProxyURL, when set, makes the app forward /auth/ paths that are not
	// its own login routes to that address (Keycloak of the idp profile).
	IdPProxyURL      *url.URL
	LogRetentionDays int
}

// Load parses the serve configuration. getenv is os.Getenv in production.
func Load(getenv func(string) string) (*Config, error) {
	c := &Config{
		Listen:                valueOr(getenv("MCP_HUB_LISTEN"), ":8443"),
		PublicURL:             getenv("MCP_HUB_PUBLIC_URL"),
		ExtraCAFile:           getenv("MCP_HUB_EXTRA_CA_FILE"),
		TLSCert:               getenv("MCP_HUB_TLS_CERT"),
		TLSKey:                getenv("MCP_HUB_TLS_KEY"),
		DatabaseURL:           getenv("MCP_HUB_DATABASE_URL"),
		DatabasePasswordFile:  getenv("MCP_HUB_DATABASE_PASSWORD_FILE"),
		BootstrapPasswordFile: valueOr(getenv("MCP_HUB_BOOTSTRAP_ADMIN_PASSWORD_FILE"), "/secrets/bootstrap-admin-password"),
		LogRetentionDays:      90,
		OIDC: OIDC{
			// Kept as written: issuers are compared as exact strings, and those
			// of Auth0 and authentik end in a slash.
			Issuer:         getenv("MCP_HUB_OIDC_ISSUER"),
			DiscoveryURL:   strings.TrimRight(getenv("MCP_HUB_OIDC_DISCOVERY_URL"), "/"),
			ClientID:       getenv("MCP_HUB_OIDC_CLIENT_ID"),
			ClientSecret:   getenv("MCP_HUB_OIDC_CLIENT_SECRET"),
			PublicClientID: valueOr(getenv("MCP_HUB_OIDC_PUBLIC_CLIENT_ID"), "mcp-hub-cli"),
			GroupsClaim:    valueOr(getenv("MCP_HUB_GROUPS_CLAIM"), "groups"),
			GroupPrefix:    valueOr(getenv("MCP_HUB_GROUP_PREFIX"), "mcp-"),
		},
		Bao: Bao{
			Addr:         getenv("MCP_HUB_BAO_ADDR"),
			RoleIDFile:   getenv("MCP_HUB_BAO_ROLE_ID_FILE"),
			SecretIDFile: getenv("MCP_HUB_BAO_SECRET_ID_FILE"),
			Mount:        valueOr(getenv("MCP_HUB_BAO_MOUNT"), "mcp-hub"),
		},
	}
	c.OIDC.Audience = valueOr(getenv("MCP_HUB_OIDC_AUDIENCE"), c.OIDC.ClientID)

	var errs []error

	if (c.TLSCert == "") != (c.TLSKey == "") {
		errs = append(errs, errors.New("MCP_HUB_TLS_CERT and MCP_HUB_TLS_KEY must be set together"))
	}

	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") {
			errs = append(errs, fmt.Errorf("MCP_HUB_PUBLIC_URL must be an https origin, got %q", c.PublicURL))
		}
		c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	}

	if v := getenv("MCP_HUB_ALLOW_PLAIN_HTTP_UPSTREAM"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("MCP_HUB_ALLOW_PLAIN_HTTP_UPSTREAM: %w", err))
		}
		c.AllowPlainHTTPUpstream = b
	}

	if v := getenv("MCP_HUB_UPSTREAM_ALLOW"); v != "" {
		for _, e := range strings.Split(v, ",") {
			if e = strings.TrimSpace(e); e != "" {
				c.UpstreamAllow = append(c.UpstreamAllow, e)
			}
		}
		if _, err := netguard.New(netguard.Options{Allow: c.UpstreamAllow}); err != nil {
			errs = append(errs, fmt.Errorf("MCP_HUB_UPSTREAM_ALLOW: %w", err))
		}
	}

	if v := getenv("MCP_HUB_LOG_LEVEL"); v != "" {
		if err := c.LogLevel.UnmarshalText([]byte(v)); err != nil {
			errs = append(errs, fmt.Errorf("MCP_HUB_LOG_LEVEL: %w", err))
		}
	}

	if v := getenv("MCP_HUB_LOG_RETENTION_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			errs = append(errs, fmt.Errorf("MCP_HUB_LOG_RETENTION_DAYS must be a positive integer, got %q", v))
		} else {
			c.LogRetentionDays = n
		}
	}

	if v := getenv("MCP_HUB_IDP_PROXY_URL"); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("MCP_HUB_IDP_PROXY_URL: invalid URL %q", v))
		} else {
			c.IdPProxyURL = u
		}
	}

	required := []struct{ name, value string }{
		{"MCP_HUB_DATABASE_URL", c.DatabaseURL},
		{"MCP_HUB_BAO_ADDR", c.Bao.Addr},
		{"MCP_HUB_BAO_ROLE_ID_FILE", c.Bao.RoleIDFile},
		{"MCP_HUB_BAO_SECRET_ID_FILE", c.Bao.SecretIDFile},
	}
	for _, r := range required {
		if r.value == "" {
			errs = append(errs, fmt.Errorf("%s is required", r.name))
		}
	}

	if c.OIDC.Enabled() {
		u, err := url.Parse(c.OIDC.Issuer)
		if err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("MCP_HUB_OIDC_ISSUER: invalid URL %q", c.OIDC.Issuer))
		}
		for _, r := range []struct{ name, value string }{
			{"MCP_HUB_OIDC_CLIENT_ID", c.OIDC.ClientID},
			{"MCP_HUB_OIDC_CLIENT_SECRET", c.OIDC.ClientSecret},
			{"MCP_HUB_PUBLIC_URL", c.PublicURL},
		} {
			if r.value == "" {
				errs = append(errs, fmt.Errorf("%s is required when MCP_HUB_OIDC_ISSUER is set", r.name))
			}
		}
	}

	return c, errors.Join(errs...)
}

// RootCAs returns the system roots plus the certificates of ExtraCAFile, or
// nil when no file is set, which means the system roots to crypto/tls.
func (c *Config) RootCAs() (*x509.CertPool, error) {
	if c.ExtraCAFile == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(c.ExtraCAFile)
	if err != nil {
		return nil, fmt.Errorf("MCP_HUB_EXTRA_CA_FILE: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("MCP_HUB_EXTRA_CA_FILE: %s holds no PEM certificate", c.ExtraCAFile)
	}
	return pool, nil
}

// DatabaseDSN returns the connection URL with the password from
// DatabasePasswordFile filled in, when there is one and the URL has none.
func (c *Config) DatabaseDSN() (string, error) {
	if c.DatabasePasswordFile == "" {
		return c.DatabaseURL, nil
	}
	u, err := url.Parse(c.DatabaseURL)
	if err != nil || u.User == nil {
		return "", errors.New("MCP_HUB_DATABASE_URL must be a postgres:// URL with a user name when MCP_HUB_DATABASE_PASSWORD_FILE is set")
	}
	if _, has := u.User.Password(); has {
		return c.DatabaseURL, nil
	}
	raw, err := os.ReadFile(c.DatabasePasswordFile)
	if err != nil {
		return "", fmt.Errorf("read database password: %w", err)
	}
	u.User = url.UserPassword(u.User.Username(), strings.TrimSpace(string(raw)))
	return u.String(), nil
}

func valueOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
