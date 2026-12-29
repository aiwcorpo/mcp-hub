package intermediary

import (
	"context"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

// SecretSource reads the client secret of a server's intermediary.
type SecretSource interface {
	GetIntermediarySecret(ctx context.Context, serverID string) (string, error)
}

// Service gives the token of the intermediary configured on a server.
type Service struct {
	Tokens  *Tokens
	Secrets SecretSource
}

func (s *Service) config(ctx context.Context, srv store.Server) (Config, error) {
	if !srv.Intermediary.Enabled() {
		return Config{}, ErrNotConfigured
	}
	secret, err := s.Secrets.GetIntermediarySecret(ctx, srv.ID)
	if err != nil {
		return Config{}, err
	}
	i := srv.Intermediary
	return Config{TokenURL: i.TokenURL, ClientID: i.ClientID, ClientSecret: secret, Scope: i.Scope, Audience: i.Audience}, nil
}

// Token returns the cached token of the server's intermediary.
func (s *Service) Token(ctx context.Context, srv store.Server) (string, error) {
	cfg, err := s.config(ctx, srv)
	if err != nil {
		return "", err
	}
	return s.Tokens.Token(ctx, srv.ID, cfg)
}

// Fresh requests a new token and leaves the cache alone, for the connection test.
func (s *Service) Fresh(ctx context.Context, srv store.Server) (Token, error) {
	cfg, err := s.config(ctx, srv)
	if err != nil {
		return Token{}, err
	}
	return Fetch(ctx, s.Tokens.HTTP, cfg)
}

// Invalidate drops the cached token of the server if it is sent.
func (s *Service) Invalidate(serverID, sent string) { s.Tokens.Invalidate(serverID, sent) }

// Forget drops the cache of the server.
func (s *Service) Forget(serverID string) { s.Tokens.Forget(serverID) }
