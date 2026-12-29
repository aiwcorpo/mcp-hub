package bootstrap

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/config"
)

func newCfg(t *testing.T) *config.Init {
	t.Helper()
	dir := t.TempDir()
	return &config.Init{
		SecretsDir: dir,
		GID:        -1,
		TLSCert:    filepath.Join(dir, "tls.crt"),
		TLSKey:     filepath.Join(dir, "tls.key"),
		TLSHosts:   []string{"mcp.corp.internal", "10.1.2.3"},
	}
}

func read(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRunCreatesFilesOnce(t *testing.T) {
	cfg := newCfg(t)
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))

	if err := Run(cfg, logger); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(log.String(), "bootstrap admin account created"); n != 1 {
		t.Fatalf("admin password announced %d times", n)
	}

	first := map[string][]byte{}
	for _, name := range []string{PostgresPassword, BaoSealKey, BaoAppRoleID, BaoAppSecretID, BaoAdminRoleID, BaoAdminSecretID, AdminPassword, "tls.crt", "tls.key"} {
		first[name] = read(t, cfg.SecretsDir, name)
		info, err := os.Stat(filepath.Join(cfg.SecretsDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o640 {
			t.Errorf("%s mode = %v", name, info.Mode().Perm())
		}
	}
	if len(first[BaoSealKey]) != 32 {
		t.Errorf("seal key is %d bytes, OpenBao needs 32", len(first[BaoSealKey]))
	}
	for _, name := range []string{PostgresPassword, BaoAppRoleID, BaoAppSecretID, BaoAdminSecretID} {
		if bytes.HasSuffix(first[name], []byte("\n")) {
			t.Errorf("%s ends with a newline", name)
		}
	}
	if len(first[BaoAppRoleID]) != 36 {
		t.Errorf("role id %q is not a UUID", first[BaoAppRoleID])
	}

	log.Reset()
	if err := Run(cfg, logger); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), "bootstrap admin account created") {
		t.Error("second run announced the admin password again")
	}
	for name, want := range first {
		if got := read(t, cfg.SecretsDir, name); !bytes.Equal(got, want) {
			t.Errorf("%s changed on the second run", name)
		}
	}
}

func TestCertificateIsUsable(t *testing.T) {
	cfg := newCfg(t)
	if err := Run(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}

	if _, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(read(t, cfg.SecretsDir, "tls.crt"))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"localhost", "mcp.corp.internal", "127.0.0.1", "10.1.2.3"} {
		if err := cert.VerifyHostname(host); err != nil {
			t.Errorf("certificate does not cover %s: %v", host, err)
		}
	}
}

func TestOperatorCertificateIsLeftAlone(t *testing.T) {
	cfg := newCfg(t)
	external := t.TempDir()
	cfg.TLSCert = filepath.Join(external, "c.pem")
	cfg.TLSKey = filepath.Join(external, "k.pem")

	if err := Run(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{cfg.TLSCert, cfg.TLSKey, filepath.Join(cfg.SecretsDir, "tls.crt")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was created", p)
		}
	}
}

func TestHalfCertificateIsAnError(t *testing.T) {
	cfg := newCfg(t)
	if err := os.WriteFile(cfg.TLSCert, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("expected an error when only the certificate exists")
	}
}
