package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bao "github.com/openbao/openbao/api/v2"
)

// TestOpenBaoIntegration needs a dev-mode OpenBao: MCP_HUB_TEST_BAO_ADDR and
// MCP_HUB_TEST_BAO_TOKEN (the dev root token). It sets up the mount and an
// AppRole itself, with the same policy as deploy/openbao.
func TestOpenBaoIntegration(t *testing.T) {
	addr, token := os.Getenv("MCP_HUB_TEST_BAO_ADDR"), os.Getenv("MCP_HUB_TEST_BAO_TOKEN")
	if addr == "" || token == "" {
		t.Skip("MCP_HUB_TEST_BAO_ADDR or MCP_HUB_TEST_BAO_TOKEN is not set")
	}
	ctx := context.Background()

	cfg := bao.DefaultConfig()
	cfg.Address = addr
	admin, err := bao.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	admin.SetToken(token)

	policy, err := os.ReadFile("../../deploy/openbao/policies/mcp-hub-app.hcl")
	if err != nil {
		t.Fatal(err)
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	mount := "mcp-hub-it-" + suffix
	roleName := "it-app-" + suffix
	policyText := string(policy)
	policyText = strings.ReplaceAll(policyText, "mcp-hub/", mount+"/")
	must := func(_ *bao.Secret, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(admin.Logical().WriteWithContext(ctx, "sys/mounts/"+mount, map[string]any{"type": "kv", "options": map[string]any{"version": "2"}}))
	if _, err := admin.Logical().WriteWithContext(ctx, "sys/auth/approle", map[string]any{"type": "approle"}); err != nil && !strings.Contains(err.Error(), "already in use") {
		t.Fatal(err)
	}
	must(admin.Logical().WriteWithContext(ctx, "sys/policies/acl/"+roleName, map[string]any{"policy": policyText}))
	must(admin.Logical().WriteWithContext(ctx, "auth/approle/role/"+roleName, map[string]any{"token_policies": []string{roleName}, "token_ttl": "1h"}))
	role, err := admin.Logical().ReadWithContext(ctx, "auth/approle/role/"+roleName+"/role-id")
	if err != nil {
		t.Fatal(err)
	}
	sec, err := admin.Logical().WriteWithContext(ctx, "auth/approle/role/"+roleName+"/secret-id", nil)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	roleFile, secretFile := filepath.Join(dir, "role"), filepath.Join(dir, "secret")
	_ = os.WriteFile(roleFile, []byte(role.Data["role_id"].(string)), 0o600)
	_ = os.WriteFile(secretFile, []byte(sec.Data["secret_id"].(string)), 0o600)

	c, err := New(Config{Addr: addr, RoleIDFile: roleFile, SecretIDFile: secretFile, Mount: mount})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(ctx, "pat/srv/user", map[string]string{"token": "abc"}); err != nil {
		t.Fatal(err)
	}
	got, err := c.Get(ctx, "pat/srv/user")
	if err != nil || got["token"] != "abc" {
		t.Fatalf("get = %v, %v", got, err)
	}
	if err := c.Delete(ctx, "pat/srv/user"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, "pat/srv/user"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}
