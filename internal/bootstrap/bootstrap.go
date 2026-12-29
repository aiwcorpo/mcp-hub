// Package bootstrap implements the init command: it generates, once, the
// secrets that the other containers read from the shared volume.
package bootstrap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/config"
)

// File names inside the secrets directory. The OpenBao configuration in
// deploy/openbao refers to the bao-* names.
const (
	PostgresPassword = "postgres-password"
	BaoSealKey       = "bao-seal.key"
	BaoAppRoleID     = "bao-app-role-id"
	BaoAppSecretID   = "bao-app-secret-id"
	BaoAdminRoleID   = "bao-admin-role-id"
	BaoAdminSecretID = "bao-admin-secret-id"
	AdminPassword    = "bootstrap-admin-password"
)

// Group offsets added to the base GID. Each consumer joins only the groups of
// the files it reads, so a compromised Keycloak cannot reach the OpenBao
// credentials or the TLS key, and OpenBao cannot reach the TLS key or the
// database password.
const (
	groupApp    = 0 // tls.crt, tls.key: the app only
	groupIdPDB  = 1 // postgres-password, bootstrap-admin-password: app and Keycloak
	groupBao    = 2 // bao-seal.key, bao-admin-*: OpenBao only
	groupBaoApp = 3 // bao-app-*: OpenBao and the app
)

func groupOffset(path string) int {
	switch filepath.Base(path) {
	case PostgresPassword, AdminPassword:
		return groupIdPDB
	case BaoSealKey, BaoAdminRoleID, BaoAdminSecretID:
		return groupBao
	case BaoAppRoleID, BaoAppSecretID:
		return groupBaoApp
	default:
		return groupApp
	}
}

const certValidity = 2 * 365 * 24 * time.Hour

// Run creates every missing secret. Existing files are never overwritten, so
// running it again is safe.
func Run(cfg *config.Init, logger *slog.Logger) error {
	// Execute-only for others: files are reachable by name, never listed.
	if err := os.MkdirAll(cfg.SecretsDir, 0o711); err != nil {
		return err
	}
	if err := os.Chmod(cfg.SecretsDir, 0o711); err != nil {
		return err
	}
	g := &generator{cfg: cfg, logger: logger}

	steps := []struct {
		name string
		do   func() error
	}{
		{PostgresPassword, func() error { return g.randomText(PostgresPassword, 24) }},
		{BaoSealKey, func() error { return g.randomBytes(BaoSealKey, 32) }},
		{BaoAppRoleID, func() error { return g.uuid(BaoAppRoleID) }},
		{BaoAppSecretID, func() error { return g.randomText(BaoAppSecretID, 32) }},
		{BaoAdminRoleID, func() error { return g.uuid(BaoAdminRoleID) }},
		{BaoAdminSecretID, func() error { return g.randomText(BaoAdminSecretID, 32) }},
		{"tls", g.certificate},
		{AdminPassword, g.adminPassword},
	}
	for _, s := range steps {
		if err := s.do(); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
	}
	return nil
}

type generator struct {
	cfg    *config.Init
	logger *slog.Logger
}

func (g *generator) path(name string) string { return filepath.Join(g.cfg.SecretsDir, name) }

// writeIfAbsent stores data under name and reports whether it created the file.
func (g *generator) writeIfAbsent(path string, data []byte) (bool, error) {
	if _, err := os.Stat(path); err == nil {
		g.logger.Info("kept existing file", "file", path)
		return false, g.chown(path, path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Chmod(tmp.Name(), 0o640); err != nil {
		return false, err
	}
	if err := g.chown(tmp.Name(), path); err != nil {
		return false, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return false, err
	}
	g.logger.Info("created file", "file", path)
	return true, nil
}

// chown sets the group of file by the name it will have in the end, which
// differs from file for a temporary file that is renamed afterwards.
func (g *generator) chown(file, final string) error {
	if g.cfg.GID < 0 {
		return nil
	}
	return os.Chown(file, 0, g.cfg.GID+groupOffset(final))
}

func (g *generator) randomBytes(name string, n int) error {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	_, err := g.writeIfAbsent(g.path(name), b)
	return err
}

// randomText writes a hex string of 2*n characters without a trailing newline,
// which both Postgres and OpenBao would otherwise treat as part of the value.
func (g *generator) randomText(name string, n int) error {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	_, err := g.writeIfAbsent(g.path(name), []byte(hex.EncodeToString(b)))
	return err
}

func (g *generator) uuid(name string) error {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	s := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	_, err := g.writeIfAbsent(g.path(name), []byte(s))
	return err
}

func (g *generator) adminPassword() error {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	pw := base64.RawURLEncoding.EncodeToString(b)
	created, err := g.writeIfAbsent(g.path(AdminPassword), []byte(pw))
	if err != nil {
		return err
	}
	if created {
		g.logger.Warn("bootstrap admin account created, this password is shown once", "user", "admin", "password", pw)
	}
	return nil
}

func (g *generator) certificate() error {
	cfg := g.cfg
	if filepath.Dir(cfg.TLSCert) != filepath.Clean(cfg.SecretsDir) || filepath.Dir(cfg.TLSKey) != filepath.Clean(cfg.SecretsDir) {
		g.logger.Info("certificate supplied by the operator, not generating", "cert", cfg.TLSCert)
		return nil
	}
	_, certErr := os.Stat(cfg.TLSCert)
	_, keyErr := os.Stat(cfg.TLSKey)
	switch {
	case certErr == nil && keyErr == nil:
		g.logger.Info("kept existing certificate", "cert", cfg.TLSCert)
		return nil
	case certErr == nil || keyErr == nil:
		return fmt.Errorf("only one of %s and %s exists, remove it or supply both", cfg.TLSCert, cfg.TLSKey)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "mcp-hub"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(certValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	for _, h := range cfg.TLSHosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}

	if _, err := g.writeIfAbsent(cfg.TLSKey, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})); err != nil {
		return err
	}
	_, err = g.writeIfAbsent(cfg.TLSCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return err
}
