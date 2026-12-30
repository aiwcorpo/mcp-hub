package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"

	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

const (
	// CallbackPath is the prefix of the redirect URI of a server, which is
	// CallbackPath + "/" + server id. Each server has its own, so that a
	// response meant for another authorization server cannot be replayed on
	// this one (RFC 9207, mix-up attacks).
	CallbackPath = "/oauth/callback"

	flowTTL    = 10 * time.Minute
	maxFlows   = 10000
	sweepEvery = time.Second

	maxTokenBytes = 8192
	// RequestTimeout bounds one request to a token endpoint.
	RequestTimeout = 10 * time.Second

	refreshSkew = time.Minute
	// minForcedRefresh keeps a server that rejects every token from driving
	// the token endpoint: a 401 refreshes only when the token is older.
	minForcedRefresh = 10 * time.Second
	failureBackoff   = 5 * time.Second
)

var (
	// ErrRefreshFailed means the token could not be refreshed for a reason that
	// may pass: the token endpoint is down or answered with an error.
	ErrRefreshFailed = errors.New("token refresh failed")
	// ErrNotRefreshed means a 401 did not lead to a new token: the token is too
	// fresh to be stale, or there is no refresh token.
	ErrNotRefreshed = errors.New("token not refreshed")
	// ErrBadFlow means the state of a callback is unknown, expired, used or
	// belongs to another session.
	ErrBadFlow = errors.New("unknown or expired authorization state")
	// ErrIssuerMismatch means the authorization response named an issuer other
	// than the one stored for the server (RFC 9207).
	ErrIssuerMismatch = errors.New("the authorization response came from another issuer")
	// ErrIssuerMissing means the authorization server announced that it adds
	// iss to its responses and this one has none (RFC 9207).
	ErrIssuerMissing = errors.New("the authorization response has no iss parameter")
	// ErrSuperseded means the server or the connection changed while a token
	// was being obtained, so the token was discarded.
	ErrSuperseded = errors.New("the connection changed while the token was being obtained")
)

// Flow is an authorization in progress, bound to the portal session that
// started it.
type Flow struct {
	UserSub     string
	ServerID    string
	SessionHash string
	// started is the server as the flow saw it; a token is stored only while
	// the server still has the same origin, token URL and client id.
	started  store.Server
	verifier string
	expires  time.Time
}

// Started returns the server as it was when the flow began. The response of
// the authorization server answers the request that was made then, so it is
// checked against these settings and not against a row edited since.
func (f Flow) Started() store.Server { return f.started }

// Service runs the connect flow and keeps the tokens of users fresh.
type Service struct {
	Creds *credentials.Service
	// HTTP dials through the outbound address policy.
	HTTP      *http.Client
	PublicURL string
	Log       *slog.Logger
	// Now is time.Now unless a test sets it.
	Now func() time.Time

	flowsMu sync.Mutex
	flows   map[string]Flow
	swept   time.Time

	refreshes singleflight.Group
	failedMu  sync.Mutex
	failed    map[string]time.Time
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// RedirectURL is where the authorization server of a server sends the user back.
func (s *Service) RedirectURL(serverID string) string {
	return s.PublicURL + CallbackPath + "/" + serverID
}

// CheckIssuer applies RFC 9207 to the iss parameter of an authorization
// response (success or error). present says whether the response had one. A
// stored issuer must match exactly; when the authorization server announced
// authorization_response_iss_parameter_supported, the parameter is required.
func CheckIssuer(srv store.Server, iss string, present bool) error {
	if srv.OAuth.IssParameterSupported && srv.OAuth.Issuer == "" {
		// Nothing to compare with: accepting any value would make the
		// requirement meaningless.
		return ErrIssuerMismatch
	}
	if !present {
		if srv.OAuth.IssParameterSupported {
			return ErrIssuerMissing
		}
		return nil
	}
	if iss == "" {
		return ErrIssuerMismatch
	}
	if srv.OAuth.Issuer != "" && iss != srv.OAuth.Issuer {
		return ErrIssuerMismatch
	}
	return nil
}

func randomState() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic("oauth: no randomness: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Service) config(ctx context.Context, srv store.Server) (*oauth2.Config, error) {
	secret, err := s.Creds.GetOAuthClientSecret(ctx, srv)
	if err != nil {
		return nil, err
	}
	style := oauth2.AuthStyleInHeader
	if secret == "" {
		style = oauth2.AuthStyleInParams
	}
	return &oauth2.Config{
		ClientID: srv.OAuth.ClientID, ClientSecret: secret, RedirectURL: s.RedirectURL(srv.ID),
		Scopes:   strings.Fields(srv.OAuth.Scope),
		Endpoint: oauth2.Endpoint{AuthURL: srv.OAuth.AuthorizationURL, TokenURL: srv.OAuth.TokenURL, AuthStyle: style},
	}, nil
}

func (s *Service) httpContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	return context.WithValue(ctx, oauth2.HTTPClient, s.HTTP), cancel
}

func resourceOptions(srv store.Server) []oauth2.AuthCodeOption {
	if srv.OAuth.Resource == "" {
		return nil
	}
	return []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("resource", srv.OAuth.Resource)}
}

// Begin starts an authorization for a user and returns the address the
// browser goes to. sessionHash identifies the portal session; the callback
// must come with the same one.
func (s *Service) Begin(ctx context.Context, srv store.Server, userSub, sessionHash string) (string, error) {
	cfg, err := s.config(ctx, srv)
	if err != nil {
		return "", err
	}
	state, verifier := randomState(), oauth2.GenerateVerifier()
	f := Flow{UserSub: userSub, ServerID: srv.ID, SessionHash: sessionHash, started: srv, verifier: verifier, expires: s.now().Add(flowTTL)}
	if !s.putFlow(state, f) {
		return "", errors.New("too many authorizations in progress")
	}
	opts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}, resourceOptions(srv)...)
	return cfg.AuthCodeURL(state, opts...), nil
}

func (s *Service) putFlow(state string, f Flow) bool {
	s.flowsMu.Lock()
	defer s.flowsMu.Unlock()
	if s.flows == nil {
		s.flows = map[string]Flow{}
	}
	now := s.now()
	if now.Sub(s.swept) >= sweepEvery {
		for k, v := range s.flows {
			if now.After(v.expires) {
				delete(s.flows, k)
			}
		}
		s.swept = now
	}
	if len(s.flows) >= maxFlows {
		return false
	}
	s.flows[state] = f
	return true
}

// TakeFlow returns the flow of a state and forgets it, so that a state works
// once. It fails for an unknown or expired state and for one that another
// session or user started.
func (s *Service) TakeFlow(state, userSub, sessionHash string) (Flow, error) {
	s.flowsMu.Lock()
	f, ok := s.flows[state]
	delete(s.flows, state)
	s.flowsMu.Unlock()
	if !ok || s.now().After(f.expires) || f.UserSub != userSub || f.SessionHash != sessionHash {
		return Flow{}, ErrBadFlow
	}
	return f, nil
}

// Exchange trades the authorization code for tokens and stores them.
func (s *Service) Exchange(ctx context.Context, f Flow, code string) error {
	if err := s.stillCurrent(ctx, f.started); err != nil {
		return err
	}
	// The code goes to the token URL the flow started with, so the secret is
	// read for that snapshot and not for the row the callback loaded.
	cfg, err := s.config(ctx, f.started)
	if err != nil {
		return err
	}
	hctx, cancel := s.httpContext(ctx)
	defer cancel()
	opts := append([]oauth2.AuthCodeOption{oauth2.VerifierOption(f.verifier)}, resourceOptions(f.started)...)
	tok, err := cfg.Exchange(hctx, code, opts...)
	if err != nil {
		return fmt.Errorf("token endpoint refused the code: %w", err)
	}
	stored, err := s.fromToken(tok, "")
	if err != nil {
		return err
	}
	if err := s.stillCurrent(ctx, f.started); err != nil {
		return err
	}
	return s.putChecked(ctx, f.UserSub, f.started, stored)
}

// putChecked stores the token and checks the server again afterwards: an
// edit committed between the check before the write and the write itself
// would otherwise leave a token bound to the old origin or client. The
// re-check and the cleanup run on a context a client disconnect cannot cancel.
func (s *Service) putChecked(ctx context.Context, userSub string, snap store.Server, tok credentials.OAuthToken) error {
	if err := s.Creds.PutOAuthToken(ctx, userSub, snap, tok); err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err := s.stillCurrent(cctx, snap)
	if err == nil {
		return nil
	}
	if derr := s.Creds.Delete(cctx, userSub, snap.ID); derr != nil {
		s.log().Error("oauth: token stored for a changed server left behind", "server", snap.ID, "err", derr)
	}
	return err
}

// stillCurrent fails with ErrSuperseded when the stored server no longer has
// the origin, token URL and client id of the snapshot. Tokens and the client
// secret are tied to them, and an edit that changes them deletes the tokens.
func (s *Service) stillCurrent(ctx context.Context, snap store.Server) error {
	cur, err := s.Creds.Store.GetServer(ctx, snap.ID)
	if errors.Is(err, store.ErrNotFound) {
		return ErrSuperseded
	}
	if err != nil {
		return err
	}
	if credentials.Origin(cur.URL) != credentials.Origin(snap.URL) || cur.OAuth.TokenURL != snap.OAuth.TokenURL || cur.OAuth.ClientID != snap.OAuth.ClientID {
		return ErrSuperseded
	}
	return nil
}

// refStill reports whether the reference of a connection is the one the
// caller started from. A disconnect removes it and a new connection replaces it.
func (s *Service) refStill(ctx context.Context, userSub, serverID string, started store.CredentialRef) error {
	ref, err := s.Creds.Ref(ctx, userSub, serverID)
	if err != nil {
		return err
	}
	if !ref.UpdatedAt.Equal(started.UpdatedAt) {
		return ErrSuperseded
	}
	return nil
}

func (s *Service) fromToken(tok *oauth2.Token, previousRefresh string) (credentials.OAuthToken, error) {
	if tok.AccessToken == "" || len(tok.AccessToken) > maxTokenBytes {
		return credentials.OAuthToken{}, errors.New("the token endpoint returned no usable access token")
	}
	if err := credentials.ValidatePAT(tok.AccessToken); err != nil {
		return credentials.OAuthToken{}, errors.New("the access token cannot be sent in a header: " + err.Error())
	}
	if tok.Type() != "Bearer" {
		return credentials.OAuthToken{}, fmt.Errorf("the token type %q is not supported, only Bearer", tok.TokenType)
	}
	refresh := tok.RefreshToken
	if refresh == "" {
		refresh = previousRefresh
	}
	if len(refresh) > maxTokenBytes {
		return credentials.OAuthToken{}, errors.New("the refresh token is too long")
	}
	// oauth2 computes Expiry from the wall clock; expires_in is taken against
	// the service clock instead, the one fresh compares with.
	now := s.now()
	expiry := tok.Expiry
	if tok.ExpiresIn > 0 {
		expiry = now.Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	return credentials.OAuthToken{AccessToken: tok.AccessToken, RefreshToken: refresh, Expiry: expiry, IssuedAt: now}, nil
}

func (s *Service) fresh(t credentials.OAuthToken) bool {
	if t.AccessToken == "" {
		return false
	}
	if t.Expiry.IsZero() {
		return true
	}
	skew := refreshSkew
	if life := t.Expiry.Sub(t.IssuedAt); !t.IssuedAt.IsZero() && life/5 < skew {
		skew = life / 5
	}
	return s.now().Before(t.Expiry.Add(-skew))
}

// AccessToken returns the access token of a user for a server and refreshes
// it first when it is about to expire. credentials.ErrNotConnected means the
// user must connect again.
func (s *Service) AccessToken(ctx context.Context, srv store.Server, userSub string) (string, error) {
	t, err := s.Creds.GetOAuthToken(ctx, userSub, srv)
	if err != nil {
		return "", err
	}
	if s.fresh(t) {
		return t.AccessToken, nil
	}
	return s.refresh(ctx, srv, userSub, "")
}

// Refresh is called after the server answered 401 to the token rejected. It
// returns a token to retry with, or ErrNotRefreshed when there is none.
func (s *Service) Refresh(ctx context.Context, srv store.Server, userSub, rejected string) (string, error) {
	return s.refresh(ctx, srv, userSub, rejected)
}

func (s *Service) refresh(ctx context.Context, srv store.Server, userSub, rejected string) (string, error) {
	key := srv.ID + "\x00" + userSub
	ch := s.refreshes.DoChan(key, func() (any, error) {
		return s.refreshOnce(context.WithoutCancel(ctx), srv, userSub, rejected, key)
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return "", r.Err
		}
		return r.Val.(string), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (s *Service) refreshOnce(ctx context.Context, srv store.Server, userSub, rejected, key string) (string, error) {
	ref, err := s.Creds.Ref(ctx, userSub, srv.ID)
	if err != nil {
		return "", err
	}
	cur, err := s.Creds.GetOAuthToken(ctx, userSub, srv)
	if err != nil {
		return "", err
	}
	if rejected == "" && s.fresh(cur) {
		return cur.AccessToken, nil
	}
	if rejected != "" {
		switch {
		case cur.AccessToken != "" && cur.AccessToken != rejected:
			return cur.AccessToken, nil
		case cur.RefreshToken == "" || s.now().Sub(cur.IssuedAt) < minForcedRefresh:
			return "", ErrNotRefreshed
		}
	}
	if cur.RefreshToken == "" {
		s.forget(ctx, srv.ID, userSub, ref)
		return "", credentials.ErrNotConnected
	}
	if s.recentFailure(key) {
		return "", fmt.Errorf("%w: the token endpoint failed a moment ago", ErrRefreshFailed)
	}

	if err := s.stillCurrent(ctx, srv); err != nil {
		return "", s.supersededAsDisconnect(err)
	}
	cfg, err := s.config(ctx, srv)
	if errors.Is(err, credentials.ErrBindingMismatch) {
		return "", fmt.Errorf("%w: %v", ErrRefreshFailed, err)
	}
	if err != nil {
		return "", err
	}
	hctx, cancel := s.httpContext(ctx)
	defer cancel()
	tok, err := cfg.TokenSource(hctx, &oauth2.Token{RefreshToken: cur.RefreshToken}).Token()
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.ErrorCode == "invalid_grant" {
			s.log().Info("oauth: refresh token rejected, connection removed", "server", srv.ID)
			s.forget(ctx, srv.ID, userSub, ref)
			return "", credentials.ErrNotConnected
		}
		s.markFailed(key)
		return "", fmt.Errorf("%w: %v", ErrRefreshFailed, err)
	}
	stored, err := s.fromToken(tok, cur.RefreshToken)
	if err != nil {
		s.markFailed(key)
		return "", fmt.Errorf("%w: %v", ErrRefreshFailed, err)
	}
	// The token endpoint took up to RequestTimeout: a disconnect, a new
	// connection or an edit of the server may have happened meanwhile.
	if err := s.stillCurrent(ctx, srv); err != nil {
		return "", s.supersededAsDisconnect(err)
	}
	if err := s.refStill(ctx, userSub, srv.ID, ref); err != nil {
		if errors.Is(err, ErrSuperseded) {
			return "", fmt.Errorf("%w: %v", ErrRefreshFailed, err)
		}
		return "", err
	}
	if err := s.putChecked(ctx, userSub, srv, stored); err != nil {
		return "", s.supersededAsDisconnect(err)
	}
	return stored.AccessToken, nil
}

// supersededAsDisconnect reports a server edited under a refresh as a lost
// connection, which is what the edit made of it.
func (s *Service) supersededAsDisconnect(err error) error {
	if errors.Is(err, ErrSuperseded) {
		return credentials.ErrNotConnected
	}
	return err
}

// forget removes a dead connection unless it was replaced since started was read.
func (s *Service) forget(ctx context.Context, serverID, userSub string, started store.CredentialRef) {
	if err := s.refStill(ctx, userSub, serverID, started); err != nil {
		return
	}
	if err := s.Creds.Delete(ctx, userSub, serverID); err != nil {
		s.log().Error("oauth: cannot remove a dead connection", "server", serverID, "err", err)
	}
}

func (s *Service) recentFailure(key string) bool {
	s.failedMu.Lock()
	defer s.failedMu.Unlock()
	at, ok := s.failed[key]
	return ok && s.now().Sub(at) < failureBackoff
}

func (s *Service) markFailed(key string) {
	s.failedMu.Lock()
	defer s.failedMu.Unlock()
	if s.failed == nil {
		s.failed = map[string]time.Time{}
	}
	if len(s.failed) > 1000 {
		clear(s.failed)
	}
	s.failed[key] = s.now()
}
