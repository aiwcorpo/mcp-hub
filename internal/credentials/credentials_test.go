package credentials

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
	"github.com/aiwcorpo/mcp-hub/internal/vault"
)

func patServer(id string) store.Server {
	return store.Server{ID: id, DisplayName: id, URL: "https://x.test", CredentialKind: store.KindPAT, CreatedBy: "u"}
}

func newService(t *testing.T) (*Service, *vault.Memory, store.Store) {
	t.Helper()
	st := memory.New()
	v := vault.NewMemory()
	for _, id := range []string{"sample", "other"} {
		if _, err := st.CreateServer(context.Background(), patServer(id), store.AdminEntry{}); err != nil {
			t.Fatal(err)
		}
	}
	return &Service{Store: st, Vault: v, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, v, st
}

func TestPATRoundTripKeepsSecretOutOfStore(t *testing.T) {
	s, v, st := newService(t)
	ctx := context.Background()

	if _, err := s.GetPAT(ctx, "u/1", patServer("sample")); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("before put: %v", err)
	}
	if err := s.PutPAT(ctx, "u/1", patServer("sample"), "pat-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutPAT(ctx, "u/1", patServer("sample"), "pat-2"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetPAT(ctx, "u/1", patServer("sample"))
	if err != nil || got != "pat-2" {
		t.Fatalf("get = %q, %v", got, err)
	}

	ref, _ := st.GetCredentialRef(ctx, "u/1", "sample")
	if strings.Contains(ref.VaultPath, "u/1") || strings.Contains(ref.VaultPath, "pat-2") || !strings.HasPrefix(ref.VaultPath, "pat/sample/") {
		t.Fatalf("vault path leaks or misplaces: %q", ref.VaultPath)
	}
	if paths := v.Paths(); len(paths) != 1 || paths[0] != ref.VaultPath {
		t.Fatalf("vault paths = %v", paths)
	}

	other, _ := s.GetPAT(ctx, "u/2", patServer("sample"))
	if other != "" {
		t.Fatal("another user can read the token")
	}
}

func TestDeleteRemovesSecretAndReference(t *testing.T) {
	s, v, _ := newService(t)
	ctx := context.Background()
	_ = s.PutPAT(ctx, "u1", patServer("sample"), "a")
	_ = s.PutPAT(ctx, "u2", patServer("sample"), "b")
	_ = s.PutPAT(ctx, "u1", patServer("other"), "c")

	if err := s.Delete(ctx, "u1", "sample"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPAT(ctx, "u1", patServer("sample")); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("after delete: %v", err)
	}
	if err := s.Delete(ctx, "u1", "sample"); err != nil {
		t.Fatalf("second delete: %v", err)
	}
	if len(v.Paths()) != 2 {
		t.Fatalf("vault paths = %v", v.Paths())
	}

	if err := s.DeleteAllForServer(ctx, "sample"); err != nil {
		t.Fatal(err)
	}
	if len(v.Paths()) != 1 {
		t.Fatalf("vault paths after server cleanup = %v", v.Paths())
	}
	if _, err := s.GetPAT(ctx, "u1", patServer("other")); err != nil {
		t.Fatalf("other server's token lost: %v", err)
	}
}

func TestValidatePAT(t *testing.T) {
	for tok, ok := range map[string]bool{
		"glpat-abc123_-.": true, "": false, " lead": false, "trail ": false, "with space": false,
		"new\nline": false, "tab\t": false, "zażółć": false, strings.Repeat("a", MaxPATBytes+1): false,
	} {
		if err := ValidatePAT(tok); (err == nil) != ok {
			t.Errorf("ValidatePAT(%q...) = %v, want ok=%v", tok[:min(len(tok), 12)], err, ok)
		}
	}
}
