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

// PutOAuthClientSecret stores the client secret of a server's OAuth client.
// An empty secret removes the stored one, so that a switch to a public client
// leaves nothing behind.
func (s *Service) PutOAuthClientSecret(ctx context.Context, serverID, secret string) error {
	if secret == "" {
		return s.DeleteOAuthClientSecret(ctx, serverID)
	}
	return s.Vault.Put(ctx, oauthClientPath(serverID), map[string]string{intermediarySecretField: secret})
}

// GetOAuthClientSecret returns the client secret, or "" for a public client.
func (s *Service) GetOAuthClientSecret(ctx context.Context, serverID string) (string, error) {
	data, err := s.Vault.Get(ctx, oauthClientPath(serverID))
	if errors.Is(err, vault.ErrNotFound) {
		return "", nil
	}
	if err != nil {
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

// PutOAuthToken stores the tokens of a user, replacing earlier ones, and the
// reference that makes the server show as connected.
func (s *Service) PutOAuthToken(ctx context.Context, userSub, serverID string, t OAuthToken) error {
	p := oauthPath(serverID, userSub)
	data := map[string]string{oauthAccessField: t.AccessToken, oauthIssuedField: t.IssuedAt.UTC().Format(time.RFC3339)}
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

// GetOAuthToken returns the tokens of a user for a server.
func (s *Service) GetOAuthToken(ctx context.Context, userSub, serverID string) (OAuthToken, error) {
	ref, err := s.Store.GetCredentialRef(ctx, userSub, serverID)
	if errors.Is(err, store.ErrNotFound) {
		return OAuthToken{}, ErrNotConnected
	}
	if err != nil {
		return OAuthToken{}, err
	}
	if ref.Kind != store.KindOAuth {
		return OAuthToken{}, ErrNotConnected
	}
	data, err := s.Vault.Get(ctx, ref.VaultPath)
	if errors.Is(err, vault.ErrNotFound) {
		return OAuthToken{}, ErrNotConnected
	}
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
