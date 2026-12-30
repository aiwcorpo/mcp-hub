package credentials

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/vault"
)

const maxOAuthSecretLen = 4096

// ValidateOAuthClientSecret checks the secret of an OAuth client. An empty
// secret is valid: a public client with PKCE has none.
func ValidateOAuthClientSecret(secret string) error {
	if len(secret) > maxOAuthSecretLen {
		return fmt.Errorf("client secret is longer than %d bytes", maxOAuthSecretLen)
	}
	for _, r := range secret {
		if r < 0x20 || r == 0x7f {
			return errors.New("client secret contains control characters")
		}
	}
	return nil
}

func oauthClientPath(serverID string) string { return "oauth-client/" + serverID }

// PutOAuthClientSecret stores the client secret of the OAuth client of srv,
// bound to the token URL and client id srv has now. An empty secret removes
// the stored one, so that a switch to a public client leaves nothing behind.
func (s *Service) PutOAuthClientSecret(ctx context.Context, srv store.Server, secret string) error {
	if secret == "" {
		return s.DeleteOAuthClientSecret(ctx, srv.ID)
	}
	data := withBinding(map[string]string{intermediarySecretField: secret}, OAuthClientBinding(srv))
	return s.Vault.Put(ctx, oauthClientPath(srv.ID), data)
}

// GetOAuthClientSecret returns the client secret, or "" for a public client.
// srv is the snapshot whose token URL the caller sends the secret to: the
// secret is refused, with ErrBindingMismatch, unless it was saved for the
// token URL and client id of srv and srv is still what the stored row says.
func (s *Service) GetOAuthClientSecret(ctx context.Context, srv store.Server) (string, error) {
	data, err := s.Vault.Get(ctx, oauthClientPath(srv.ID))
	if errors.Is(err, vault.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	cur, err := s.currentServer(ctx, srv.ID)
	if errors.Is(err, ErrNotConnected) {
		return "", ErrBindingMismatch
	}
	if err != nil {
		return "", err
	}
	if err := s.checkAdminSecret(srv.ID, data, OAuthClientBinding(srv), OAuthClientBinding(cur)); err != nil {
		return "", err
	}
	return data[intermediarySecretField], nil
}

// DeleteOAuthClientSecret removes the client secret, also when none is stored.
func (s *Service) DeleteOAuthClientSecret(ctx context.Context, serverID string) error {
	return s.Vault.Delete(ctx, oauthClientPath(serverID))
}

// OAuthToken is what the hub holds for one user on one server.
type OAuthToken struct {
	AccessToken  string
	RefreshToken string
	// Expiry is zero when the authorization server announced no lifetime.
	Expiry   time.Time
	IssuedAt time.Time
}

const (
	oauthAccessField  = "access_token"
	oauthRefreshField = "refresh_token"
	oauthExpiryField  = "expiry"
	oauthIssuedField  = "issued_at"
)

func oauthPath(serverID, userSub string) string {
	sum := sha256.Sum256([]byte(userSub))
	return "oauth/" + serverID + "/" + hex.EncodeToString(sum[:16])
}

// PutOAuthToken stores the tokens of a user for the server as srv describes
// it, replacing earlier ones, and the reference that makes the server show as
// connected. The tokens are bound to the origin, token URL and client id of srv.
func (s *Service) PutOAuthToken(ctx context.Context, userSub string, srv store.Server, t OAuthToken) error {
	serverID := srv.ID
	p := oauthPath(serverID, userSub)
	data := withBinding(map[string]string{oauthAccessField: t.AccessToken, oauthIssuedField: t.IssuedAt.UTC().Format(time.RFC3339)}, UserBinding(srv))
	if t.RefreshToken != "" {
		data[oauthRefreshField] = t.RefreshToken
	}
	if !t.Expiry.IsZero() {
		data[oauthExpiryField] = t.Expiry.UTC().Format(time.RFC3339)
	}
	if err := s.Vault.Put(ctx, p, data); err != nil {
		return err
	}
	err := s.Store.PutCredentialRef(ctx, store.CredentialRef{UserSub: userSub, ServerID: serverID, Kind: store.KindOAuth, VaultPath: p})
	if err != nil {
		if _, gerr := s.Store.GetCredentialRef(ctx, userSub, serverID); errors.Is(gerr, store.ErrNotFound) {
			_ = s.Vault.Delete(ctx, p)
		}
	}
	return err
}

// GetOAuthToken returns the tokens of a user for the server as srv describes
// it. ErrNotConnected also covers tokens bound to another origin, kind or
// client than srv or the stored row has; the ones that do not fit the row are
// deleted.
func (s *Service) GetOAuthToken(ctx context.Context, userSub string, srv store.Server) (OAuthToken, error) {
	ref, err := s.Ref(ctx, userSub, srv.ID)
	if err != nil {
		return OAuthToken{}, err
	}
	if ref.Kind != store.KindOAuth {
		return OAuthToken{}, ErrNotConnected
	}
	data, err := s.verified(ctx, ref, &srv)
	if err != nil {
		return OAuthToken{}, err
	}
	t := OAuthToken{AccessToken: data[oauthAccessField], RefreshToken: data[oauthRefreshField]}
	if t.AccessToken == "" && t.RefreshToken == "" {
		return OAuthToken{}, ErrNotConnected
	}
	t.Expiry = parseTime(data[oauthExpiryField])
	t.IssuedAt = parseTime(data[oauthIssuedField])
	return t, nil
}

func parseTime(s string) time.Time {
	if strings.TrimSpace(s) == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}
