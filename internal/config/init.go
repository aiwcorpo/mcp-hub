package config

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
)

// Init is the configuration of the init command.
type Init struct {
	// SecretsDir is the volume that receives the generated files.
	SecretsDir string
	// GID is the base group. Generated files go to GID..GID+3 by consumer (see
	// bootstrap.groupOffset) so containers sharing the volume read only their
	// own files. Negative skips the ownership change.
	GID int
	// TLSHosts are extra DNS names or IP addresses for the self-signed certificate.
	TLSHosts []string
	// TLSCert and TLSKey are where the app expects its certificate. A pair
	// outside SecretsDir belongs to the operator and is never generated.
	TLSCert string
	TLSKey  string
}

// LoadInit parses the init configuration.
func LoadInit(getenv func(string) string) (*Init, error) {
	c := &Init{
		SecretsDir: valueOr(getenv("MCP_HUB_SECRETS_DIR"), "/secrets"),
		GID:        -1,
	}
	c.TLSCert = valueOr(getenv("MCP_HUB_TLS_CERT"), filepath.Join(c.SecretsDir, "tls.crt"))
	c.TLSKey = valueOr(getenv("MCP_HUB_TLS_KEY"), filepath.Join(c.SecretsDir, "tls.key"))

	if v := getenv("MCP_HUB_INIT_GID"); v != "" {
		gid, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("MCP_HUB_INIT_GID: %w", err)
		}
		c.GID = gid
	}

	for _, h := range strings.Split(getenv("MCP_HUB_INIT_TLS_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			c.TLSHosts = append(c.TLSHosts, h)
		}
	}
	if pub := getenv("MCP_HUB_PUBLIC_URL"); pub != "" {
		u, err := url.Parse(pub)
		if err != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("MCP_HUB_PUBLIC_URL: invalid URL %q", pub)
		}
		c.TLSHosts = append(c.TLSHosts, u.Hostname())
	}
	return c, nil
}
