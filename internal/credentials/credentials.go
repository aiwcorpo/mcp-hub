// Package credentials keeps the credentials that users hold for the systems
// behind MCP servers. The secret goes to OpenBao, the reference to Postgres.
package credentials

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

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

// PutIntermediarySecret stores the client secret of the intermediary of srv,
// bound to the token URL and client id srv has now.
func (s *Service) PutIntermediarySecret(ctx context.Context, srv store.Server, secret string) error {
	data := withBinding(map[string]string{intermediarySecretField: secret}, IntermediaryBinding(srv))
	return s.Vault.Put(ctx, intermediaryPath(srv.ID), data)
}

// GetIntermediarySecret returns the client secret of a server's intermediary.
// srv is the snapshot the caller sends the secret to: the secret is refused,
// with ErrBindingMismatch, unless it was saved for the token URL, client id
// and origin of srv and srv is still what the stored row says.
func (s *Service) GetIntermediarySecret(ctx context.Context, srv store.Server) (string, error) {
	data, err := s.Vault.Get(ctx, intermediaryPath(srv.ID))
	if errors.Is(err, vault.ErrNotFound) {
		return "", ErrNoIntermediarySecret
	}
	if err != nil {
		return "", err
	}
	if data[intermediarySecretField] == "" {
		return "", ErrNoIntermediarySecret
	}
	// The row is read after the secret, so it is at least as new as the
	// binding the secret was saved with.
	cur, err := s.currentServer(ctx, srv.ID)
	if errors.Is(err, ErrNotConnected) {
		return "", ErrNoIntermediarySecret
	}
	if err != nil {
		return "", err
	}
	if err := s.checkAdminSecret(srv.ID, data, IntermediaryBinding(srv), IntermediaryBinding(cur)); err != nil {
		return "", err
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
	// Log receives binding mismatches; slog.Default when nil.
	Log *slog.Logger

	mismatches onceLog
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

// PutPAT stores the token of a user for the server as srv describes it,
// replacing an earlier one, and records what it is bound to. The secret is
// written before the reference so that a reference never points at nothing.
func (s *Service) PutPAT(ctx context.Context, userSub string, srv store.Server, token string) error {
	p := path(srv.ID, userSub)
	if err := s.Vault.Put(ctx, p, withBinding(map[string]string{patField: token}, UserBinding(srv))); err != nil {
		return err
	}
	err := s.Store.PutCredentialRef(ctx, store.CredentialRef{UserSub: userSub, ServerID: srv.ID, Kind: store.KindPAT, VaultPath: p})
	if err != nil {
		// The server may have been deleted between the write and the
		// reference. With no reference the secret is unreachable, so remove it.
		if _, gerr := s.Store.GetCredentialRef(ctx, userSub, srv.ID); errors.Is(gerr, store.ErrNotFound) {
			_ = s.Vault.Delete(ctx, p)
		}
	}
	return err
}

// GetPAT returns the token of a user for the server as srv describes it, or
// ErrNotConnected when there is none or it was saved for another origin or
// credential kind than srv has. srv is the snapshot the caller sends the token
// to, so the destination is the one the token was bound to whatever an admin
// does meanwhile.
func (s *Service) GetPAT(ctx context.Context, userSub string, srv store.Server) (string, error) {
	ref, err := s.Ref(ctx, userSub, srv.ID)
	if err != nil {
		return "", err
	}
	if ref.Kind != store.KindPAT {
		return "", ErrNotConnected
	}
	data, err := s.verified(ctx, ref, &srv)
	if err != nil {
		return "", err
	}
	tok := data[patField]
	if tok == "" {
		return "", ErrNotConnected
	}
	return tok, nil
}

// Ref returns the reference of a user's credential as stored, without
// reading the vault. Use Status for what a user is shown.
func (s *Service) Ref(ctx context.Context, userSub, serverID string) (store.CredentialRef, error) {
	ref, err := s.Store.GetCredentialRef(ctx, userSub, serverID)
	if errors.Is(err, store.ErrNotFound) {
		return ref, ErrNotConnected
	}
	return ref, err
}

// Status returns the reference of a user's credential if it is usable: the
// secret exists and is bound to the server as it is now. One that is not is
// deleted and reported as ErrNotConnected.
func (s *Service) Status(ctx context.Context, userSub, serverID string) (store.CredentialRef, error) {
	ref, err := s.Ref(ctx, userSub, serverID)
	if err != nil {
		return ref, err
	}
	if _, err := s.verified(ctx, ref, nil); err != nil {
		return store.CredentialRef{}, err
	}
	return ref, nil
}

// Connections returns the usable credential references of a user, dropping
// the ones whose binding no longer matches their server.
func (s *Service) Connections(ctx context.Context, userSub string) ([]store.CredentialRef, error) {
	refs, err := s.Store.ListUserCredentialRefs(ctx, userSub)
	if err != nil {
		return nil, err
	}
	out := refs[:0]
	for _, ref := range refs {
		if _, err := s.verified(ctx, ref, nil); err != nil {
			if errors.Is(err, ErrNotConnected) {
				continue
			}
			return nil, err
		}
		out = append(out, ref)
	}
	return out, nil
}

// verified reads the vault entry of a user credential and checks that it is
// bound to the server row as it is now. On a mismatch the credential is
// deleted, logged once, and ErrNotConnected is returned: whatever an edit of
// the server, or a race with one, did to the row, a secret never outlives the
// origin, kind and OAuth client it was saved for.
//
// snap, when set, is the server the caller is about to send the secret to. The
// binding must match it as well, without deleting anything: a mismatch there
// means the caller works from an older row than the credential, which is the
// fresh one.
func (s *Service) verified(ctx context.Context, ref store.CredentialRef, snap *store.Server) (map[string]string, error) {
	data, err := s.Vault.Get(ctx, ref.VaultPath)
	if errors.Is(err, vault.ErrNotFound) {
		return nil, ErrNotConnected
	}
	if err != nil {
		return nil, err
	}
	// The row is read after the secret, so it is at least as new as the
	// binding the secret was saved with.
	srv, err := s.currentServer(ctx, ref.ServerID)
	if err != nil {
		return nil, err
	}
	diff := mismatch(data, UserBinding(srv))
	if diff == "" && ref.Kind != srv.CredentialKind {
		diff = "kind"
	}
	if diff != "" {
		s.dropMismatched(ctx, ref, diff)
		return nil, ErrNotConnected
	}
	if snap != nil && mismatch(data, UserBinding(*snap)) != "" {
		return nil, ErrNotConnected
	}
	return data, nil
}

func (s *Service) dropMismatched(ctx context.Context, ref store.CredentialRef, diff string) {
	// A disconnected client must not leave the secret behind, and a newer
	// credential stored by the user meanwhile must not be removed. The
	// reference goes first and only if it is still the one that was read; the
	// secret is unreachable without it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	gone, err := s.Store.DeleteCredentialRefAt(ctx, ref.UserSub, ref.ServerID, ref.UpdatedAt)
	if err == nil && gone {
		err = s.Vault.Delete(ctx, ref.VaultPath)
	}
	if err != nil {
		s.log().Error("credentials: cannot remove a credential whose binding does not match", "server", ref.ServerID, "err", err)
		return
	}
	if gone && s.mismatches.first(ref.VaultPath+"\x00"+ref.UpdatedAt.String()) {
		s.log().Warn("credentials: credential removed, it was saved for a different server configuration", "server", ref.ServerID, "kind", ref.Kind, "differs", diff)
	}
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
