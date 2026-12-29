// Package credentials keeps the credentials that users hold for the systems
// behind MCP servers. The secret goes to OpenBao, the reference to Postgres.
package credentials

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/vault"
)

// ErrNotConnected means the user has stored no credential for the server.
var ErrNotConnected = errors.New("no credential stored")

// ErrNoIntermediarySecret means the vault holds no client secret for the server.
var ErrNoIntermediarySecret = errors.New("no intermediary client secret stored")

// MaxPATBytes bounds a pasted token. Real tokens are far shorter.
const MaxPATBytes = 8192

const (
	patField                 = "token"
	intermediarySecretField  = "client_secret"
	maxIntermediarySecretLen = 4096
)

// ValidateIntermediarySecret rejects an empty or oversized client secret and
// control characters, which no token endpoint accepts in a header value.
func ValidateIntermediarySecret(secret string) error {
	if secret == "" {
		return errors.New("client secret is empty")
	}
	if len(secret) > maxIntermediarySecretLen {
		return fmt.Errorf("client secret is longer than %d bytes", maxIntermediarySecretLen)
	}
	for _, r := range secret {
		if r < 0x20 || r == 0x7f {
			return errors.New("client secret contains control characters")
		}
	}
	return nil
}

func intermediaryPath(serverID string) string { return "intermediary/" + serverID }

// PutIntermediarySecret stores the client secret of a server's intermediary.
func (s *Service) PutIntermediarySecret(ctx context.Context, serverID, secret string) error {
	return s.Vault.Put(ctx, intermediaryPath(serverID), map[string]string{intermediarySecretField: secret})
}

// GetIntermediarySecret returns the client secret of a server's intermediary.
func (s *Service) GetIntermediarySecret(ctx context.Context, serverID string) (string, error) {
	data, err := s.Vault.Get(ctx, intermediaryPath(serverID))
	if errors.Is(err, vault.ErrNotFound) {
		return "", ErrNoIntermediarySecret
	}
	if err != nil {
		return "", err
	}
	if data[intermediarySecretField] == "" {
		return "", ErrNoIntermediarySecret
	}
	return data[intermediarySecretField], nil
}

// DeleteIntermediarySecret removes the client secret, also when none is stored.
func (s *Service) DeleteIntermediarySecret(ctx context.Context, serverID string) error {
	return s.Vault.Delete(ctx, intermediaryPath(serverID))
}

// Service stores and reads credentials.
type Service struct {
	Store store.Store
	Vault vault.Secrets
}

// path is where a user's PAT for a server lives under the KV mount. The
// subject is hashed because it is free text of the IdP and may contain
// characters that mean something in a path.
func path(serverID, userSub string) string {
	sum := sha256.Sum256([]byte(userSub))
	return "pat/" + serverID + "/" + hex.EncodeToString(sum[:16])
}

// ValidatePAT rejects values that cannot be an HTTP header token.
func ValidatePAT(token string) error {
	switch {
	case token == "":
		return errors.New("token is empty")
	case len(token) > MaxPATBytes:
		return fmt.Errorf("token is longer than %d bytes", MaxPATBytes)
	case strings.TrimSpace(token) != token:
		return errors.New("token has leading or trailing whitespace")
	}
	for _, r := range token {
		if r < 0x21 || r > 0x7e {
			return errors.New("token contains characters that are not allowed in a header")
		}
	}
	return nil
}

// PutPAT stores the token of a user, replacing an earlier one. The secret is
// written before the reference so that a reference never points at nothing.
func (s *Service) PutPAT(ctx context.Context, userSub, serverID, token string) error {
	p := path(serverID, userSub)
	if err := s.Vault.Put(ctx, p, map[string]string{patField: token}); err != nil {
		return err
	}
	err := s.Store.PutCredentialRef(ctx, store.CredentialRef{UserSub: userSub, ServerID: serverID, Kind: store.KindPAT, VaultPath: p})
	if err != nil {
		// The server may have been deleted between the write and the
		// reference. With no reference the secret is unreachable, so remove it.
		if _, gerr := s.Store.GetCredentialRef(ctx, userSub, serverID); errors.Is(gerr, store.ErrNotFound) {
			_ = s.Vault.Delete(ctx, p)
		}
	}
	return err
}

// GetPAT returns the token of a user for a server.
func (s *Service) GetPAT(ctx context.Context, userSub, serverID string) (string, error) {
	ref, err := s.Store.GetCredentialRef(ctx, userSub, serverID)
	if errors.Is(err, store.ErrNotFound) {
		return "", ErrNotConnected
	}
	if err != nil {
		return "", err
	}
	data, err := s.Vault.Get(ctx, ref.VaultPath)
	if errors.Is(err, vault.ErrNotFound) {
		return "", ErrNotConnected
	}
	if err != nil {
		return "", err
	}
	tok := data[patField]
	if tok == "" {
		return "", ErrNotConnected
	}
	return tok, nil
}

// Status returns the reference of a user's credential without touching the vault.
func (s *Service) Status(ctx context.Context, userSub, serverID string) (store.CredentialRef, error) {
	ref, err := s.Store.GetCredentialRef(ctx, userSub, serverID)
	if errors.Is(err, store.ErrNotFound) {
		return ref, ErrNotConnected
	}
	return ref, err
}

// Delete removes a user's credential. The secret goes first: if that fails
// the reference stays and the caller can retry.
func (s *Service) Delete(ctx context.Context, userSub, serverID string) error {
	ref, err := s.Store.GetCredentialRef(ctx, userSub, serverID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.Vault.Delete(ctx, ref.VaultPath); err != nil {
		return err
	}
	return s.Store.DeleteCredentialRef(ctx, userSub, serverID)
}

// DeleteAllForServer removes every user's credential for a server, used when
// the server is deleted or its credential kind changes. Deleting the server
// row also drops the references, so call this before that.
func (s *Service) DeleteAllForServer(ctx context.Context, serverID string) error {
	refs, err := s.Store.ListServerCredentialRefs(ctx, serverID)
	if err != nil {
		return err
	}
	for _, r := range refs {
		if err := s.Vault.Delete(ctx, r.VaultPath); err != nil {
			return err
		}
	}
	return s.Store.DeleteServerCredentialRefs(ctx, serverID)
}
