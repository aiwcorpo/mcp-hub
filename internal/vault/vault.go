// Package vault is the client of OpenBao: AppRole login with renewal, and
// KV v2 under the mount of the app. Everything secret that a user hands to the
// app ends up here and nowhere else.
package vault

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	bao "github.com/openbao/openbao/api/v2"
)

// ErrNotFound is returned by Get when nothing is stored at the path.
var ErrNotFound = errors.New("secret not found")

// Secrets is the part of the vault the rest of the app depends on.
type Secrets interface {
	Put(ctx context.Context, path string, data map[string]string) error
	Get(ctx context.Context, path string) (map[string]string, error)
	// Delete removes the secret with all its versions.
	Delete(ctx context.Context, path string) error
}

// Config locates OpenBao and the AppRole credentials of the app.
type Config struct {
	Addr         string
	RoleIDFile   string
	SecretIDFile string
	Mount        string
	Logger       *slog.Logger
	// HTTPClient is optional; tests and TLS setups pass their own.
	HTTPClient *http.Client
}

// Client is a Secrets backed by OpenBao.
type Client struct {
	cfg Config
	api *bao.Client
	log *slog.Logger

	loginMu sync.Mutex
}

// New builds the client. It does not contact OpenBao; call Connect.
func New(cfg Config) (*Client, error) {
	ac := bao.DefaultConfig()
	ac.Address = cfg.Addr
	if cfg.HTTPClient != nil {
		ac.HttpClient = cfg.HTTPClient
	}
	if ac.Error != nil {
		return nil, ac.Error
	}
	api, err := bao.NewClient(ac)
	if err != nil {
		return nil, fmt.Errorf("openbao client: %w", err)
	}
	// The token comes only from the AppRole login, never from BAO_TOKEN.
	api.ClearToken()
	if cfg.Mount == "" {
		cfg.Mount = "mcp-hub"
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Client{cfg: cfg, api: api, log: log}, nil
}

func readTrimmed(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return v, nil
}

// login exchanges the AppRole credentials for a token and returns its lease.
// The files are read on every login so that a rotated secret id is picked up.
func (c *Client) login(ctx context.Context) (time.Duration, error) {
	roleID, err := readTrimmed(c.cfg.RoleIDFile)
	if err != nil {
		return 0, fmt.Errorf("read role id: %w", err)
	}
	secretID, err := readTrimmed(c.cfg.SecretIDFile)
	if err != nil {
		return 0, fmt.Errorf("read secret id: %w", err)
	}
	sec, err := c.api.Logical().WriteWithContext(ctx, "auth/approle/login", map[string]any{
		"role_id":   roleID,
		"secret_id": secretID,
	})
	if err != nil {
		return 0, fmt.Errorf("approle login: %w", err)
	}
	if sec == nil || sec.Auth == nil || sec.Auth.ClientToken == "" {
		return 0, errors.New("approle login returned no token")
	}
	c.api.SetToken(sec.Auth.ClientToken)
	return time.Duration(sec.Auth.LeaseDuration) * time.Second, nil
}

// Connect logs in, retrying while OpenBao is still starting, until ctx ends.
func (c *Client) Connect(ctx context.Context) (time.Duration, error) {
	delay := time.Second
	for {
		c.loginMu.Lock()
		lease, err := c.login(ctx)
		c.loginMu.Unlock()
		if err == nil {
			return lease, nil
		}
		c.log.Warn("openbao login failed, retrying", "err", err, "retry_in", delay)
		select {
		case <-ctx.Done():
			return 0, fmt.Errorf("%w (last error: %v)", ctx.Err(), err)
		case <-time.After(delay):
		}
		if delay < 10*time.Second {
			delay *= 2
		}
	}
}

// reloginAfterDenied logs in again when a call failed with 403, which is what
// an expired or revoked token produces. The caller retries once.
func (c *Client) reloginAfterDenied(ctx context.Context, failedErr error) bool {
	var re *bao.ResponseError
	if !errors.As(failedErr, &re) || re.StatusCode != http.StatusForbidden {
		return false
	}
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	if _, err := c.login(ctx); err != nil {
		c.log.Error("openbao re-login failed", "err", err)
		return false
	}
	return true
}

// Renew keeps the token alive until ctx ends: renew at two thirds of the lease,
// log in again when renewal fails (the token reached its maximum age or was
// revoked).
func (c *Client) Renew(ctx context.Context, lease time.Duration) {
	for {
		wait := lease * 2 / 3
		if wait < time.Second {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}

		sec, err := c.api.Auth().Token().RenewSelfWithContext(ctx, 0)
		if err == nil && sec != nil && sec.Auth != nil && sec.Auth.LeaseDuration > 0 {
			lease = time.Duration(sec.Auth.LeaseDuration) * time.Second
			c.log.Debug("openbao token renewed", "lease", lease)
			continue
		}
		if ctx.Err() != nil {
			return
		}
		c.log.Info("openbao token not renewable, logging in again", "err", err)
		c.loginMu.Lock()
		l, lerr := c.login(ctx)
		c.loginMu.Unlock()
		if lerr != nil {
			c.log.Error("openbao login failed", "err", lerr)
			lease = 5 * time.Second
			continue
		}
		lease = l
	}
}

// Ready reports whether the current token works.
func (c *Client) Ready(ctx context.Context) error {
	_, err := c.api.Auth().Token().LookupSelfWithContext(ctx)
	return err
}

func (c *Client) kv() *bao.KVv2 { return c.api.KVv2(c.cfg.Mount) }

func (c *Client) Put(ctx context.Context, path string, data map[string]string) error {
	payload := make(map[string]any, len(data))
	for k, v := range data {
		payload[k] = v
	}
	_, err := c.kv().Put(ctx, path, payload)
	if err != nil && c.reloginAfterDenied(ctx, err) {
		_, err = c.kv().Put(ctx, path, payload)
	}
	if err != nil {
		return fmt.Errorf("write secret: %w", err)
	}
	return nil
}

func (c *Client) Get(ctx context.Context, path string) (map[string]string, error) {
	sec, err := c.kv().Get(ctx, path)
	if err != nil && !errors.Is(err, bao.ErrSecretNotFound) && c.reloginAfterDenied(ctx, err) {
		sec, err = c.kv().Get(ctx, path)
	}
	if errors.Is(err, bao.ErrSecretNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read secret: %w", err)
	}
	out := make(map[string]string, len(sec.Data))
	for k, v := range sec.Data {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out, nil
}

func (c *Client) Delete(ctx context.Context, path string) error {
	err := c.kv().DeleteMetadata(ctx, path)
	if err != nil && c.reloginAfterDenied(ctx, err) {
		err = c.kv().DeleteMetadata(ctx, path)
	}
	if err != nil {
		return fmt.Errorf("delete secret: %w", err)
	}
	return nil
}

var _ Secrets = (*Client)(nil)
