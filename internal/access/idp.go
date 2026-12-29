package access

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/aiwcorpo/mcp-hub/internal/config"
)

// ErrNoIdP is returned when no identity provider is configured.
var ErrNoIdP = errors.New("no identity provider configured")

// ErrInvalidToken wraps every reason a bearer token is refused.
var ErrInvalidToken = errors.New("invalid token")

const (
	retryAfterFailure = 5 * time.Second
	discoveryTimeout  = 15 * time.Second
)

// IdP is the identity provider of the installation. Discovery happens on first
// use and is retried, so the app can start before the provider does.
type IdP struct {
	cfg       config.OIDC
	publicURL string
	// HTTP talks to the provider: discovery, keys and the code exchange of the
	// portal login. Nil means http.DefaultClient. Set it before first use.
	HTTP *http.Client

	mu        sync.Mutex
	provider  *oidc.Provider
	verifier  *oidc.IDTokenVerifier
	lastError time.Time
	lastErr   error
}

// NewIdP returns nil when the configuration has no issuer. publicURL is the
// origin of the app, used for the redirect URI of the portal login.
func NewIdP(cfg config.OIDC, publicURL string) *IdP {
	if !cfg.Enabled() {
		return nil
	}
	return &IdP{cfg: cfg, publicURL: publicURL}
}

// Config returns the OIDC settings.
func (i *IdP) Config() config.OIDC { return i.cfg }

func (i *IdP) discover(ctx context.Context) (*oidc.Provider, *oidc.IDTokenVerifier, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.provider != nil {
		return i.provider, i.verifier, nil
	}
	if i.lastErr != nil && time.Since(i.lastError) < retryAfterFailure {
		return nil, nil, i.lastErr
	}

	// Discovery is shared by all requests, so one client hanging up must not
	// fail it for the others.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discoveryTimeout)
	defer cancel()
	ctx = i.ClientContext(ctx)
	base := i.cfg.Issuer
	dctx := ctx
	if i.cfg.DiscoveryURL != "" {
		base = i.cfg.DiscoveryURL
		dctx = oidc.InsecureIssuerURLContext(ctx, i.cfg.Issuer)
	}
	p, err := oidc.NewProvider(dctx, base)
	if err == nil && i.cfg.DiscoveryURL != "" {
		var doc struct {
			Issuer string `json:"issuer"`
		}
		if cerr := p.Claims(&doc); cerr != nil {
			err = cerr
		} else if doc.Issuer != i.cfg.Issuer {
			err = fmt.Errorf("discovery document at %s names issuer %q, configured issuer is %q", base, doc.Issuer, i.cfg.Issuer)
		}
	}
	if err != nil {
		i.lastErr = fmt.Errorf("oidc discovery: %w", err)
		i.lastError = time.Now()
		return nil, nil, i.lastErr
	}
	i.provider = p
	i.verifier = p.Verifier(&oidc.Config{ClientID: i.cfg.Audience})
	i.lastErr = nil
	return i.provider, i.verifier, nil
}

// ClientContext returns ctx carrying the HTTP client of the provider, the way
// go-oidc and x/oauth2 look it up.
func (i *IdP) ClientContext(ctx context.Context) context.Context {
	if i.HTTP == nil {
		return ctx
	}
	return oidc.ClientContext(ctx, i.HTTP)
}

// Ready reports whether discovery has succeeded.
func (i *IdP) Ready(ctx context.Context) error {
	_, _, err := i.discover(ctx)
	return err
}

// OAuthConfig returns the oauth2 client of the portal login.
func (i *IdP) OAuthConfig(ctx context.Context) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	p, _, err := i.discover(ctx)
	if err != nil {
		return nil, nil, err
	}
	return &oauth2.Config{
		ClientID:     i.cfg.ClientID,
		ClientSecret: i.cfg.ClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  strings.TrimRight(i.publicURL, "/") + "/auth/callback",
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}, p.Verifier(&oidc.Config{ClientID: i.cfg.ClientID}), nil
}

// EndSessionEndpoint is the provider's RP-initiated logout URL, if it has one.
func (i *IdP) EndSessionEndpoint(ctx context.Context) string {
	p, _, err := i.discover(ctx)
	if err != nil {
		return ""
	}
	var doc struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := p.Claims(&doc); err != nil {
		return ""
	}
	return doc.EndSession
}

// VerifyAccessToken validates a bearer token of an AI client: signature from
// the JWKS of the issuer, issuer, expiry and audience. The groups claim and
// the prefix decide what the principal may see.
func (i *IdP) VerifyAccessToken(ctx context.Context, raw string) (*Principal, error) {
	_, v, err := i.discover(ctx)
	if err != nil {
		return nil, err
	}
	tok, err := v.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	return i.principal(tok, true)
}

// PrincipalFromIDToken builds the principal of a portal login.
func (i *IdP) PrincipalFromIDToken(tok *oidc.IDToken) (*Principal, error) {
	return i.principal(tok, false)
}

func (i *IdP) principal(tok *oidc.IDToken, rejectIDTokens bool) (*Principal, error) {
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if rejectIDTokens {
		if typ, _ := claims["typ"].(string); strings.EqualFold(typ, "ID") {
			return nil, fmt.Errorf("%w: an ID token is not an access token", ErrInvalidToken)
		}
	}
	str := func(k string) string { s, _ := claims[k].(string); return s }
	return NewPrincipal(tok.Subject, str("preferred_username"), str("name"), str("email"), groupsClaim(claims[i.cfg.GroupsClaim]), i.cfg.GroupPrefix), nil
}

func groupsClaim(v any) []string {
	switch g := v.(type) {
	case []any:
		out := make([]string, 0, len(g))
		for _, x := range g {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		return strings.Fields(strings.ReplaceAll(g, ",", " "))
	}
	return nil
}
