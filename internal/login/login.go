// Package login signs users in to the portal. With an identity provider it
// runs the OIDC authorization code flow with PKCE; without one only the
// bootstrap admin from init can sign in. The result is the same in both cases:
// a server-side session behind an opaque cookie, with a CSRF token.
package login

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

const (
	sessionCookie = "__Host-mcp_hub_session"
	flowCookie    = "__Host-mcp_hub_oidc"

	// BootstrapUser is the name of the local admin.
	BootstrapUser = "admin"

	// CSRFHeader carries the session's CSRF token on unsafe API requests.
	CSRFHeader = "X-CSRF-Token"

	// The portal session keeps the groups from the ID token, so the TTL is
	// also how long a removed admin keeps access. Sign-in again is silent
	// while the identity provider session lives.
	sessionTTL = time.Hour
	flowTTL    = 10 * time.Minute

	// maxFlows bounds the sign-ins in progress; sweepEvery bounds how often
	// the map is scanned for expired ones.
	maxFlows   = 10000
	sweepEvery = time.Second
)

// ErrNoSession means the request carries no valid session cookie.
var ErrNoSession = errors.New("no session")

// Manager owns the login routes and the session lookup.
type Manager struct {
	Store     store.Store
	IdP       *access.IdP
	Prefix    string
	PublicURL string
	Log       *slog.Logger

	flowsMu sync.Mutex
	flows   map[string]flow
	swept   time.Time
	limiter attemptLimiter
}

type flow struct {
	nonce    string
	verifier string
	next     string
	expires  time.Time
}

// New builds a Manager. idp may be nil.
func New(st store.Store, idp *access.IdP, prefix, publicURL string, log *slog.Logger) *Manager {
	return &Manager{Store: st, IdP: idp, Prefix: prefix, PublicURL: publicURL, Log: log, flows: map[string]flow{}}
}

// Register adds the /auth routes.
func (m *Manager) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", m.handleLogin)
	mux.HandleFunc("GET /auth/callback", m.handleCallback)
	mux.HandleFunc("POST /auth/local", m.handleLocal)
	mux.HandleFunc("POST /auth/logout", m.handleLogout)
}

// LocalLoginEnabled reports whether the bootstrap admin can sign in, which is
// only the case while no identity provider is configured.
func (m *Manager) LocalLoginEnabled() bool { return m.IdP == nil }

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("login: no randomness: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

func (m *Manager) origin(r *http.Request) string {
	if m.PublicURL != "" {
		return m.PublicURL
	}
	return "https://" + r.Host
}

// safeNext keeps only paths of this app, so login cannot redirect elsewhere.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return next
}

func (m *Manager) setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(ttl.Seconds()),
	})
}

func (m *Manager) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

func (m *Manager) startSession(ctx context.Context, w http.ResponseWriter, p *access.Principal) error {
	id := randomToken(32)
	now := time.Now()
	name := p.Username
	if name == "" {
		name = p.DisplayName()
	}
	err := m.Store.CreateSession(ctx, store.Session{
		IDHash: hashID(id), Subject: p.Subject, Name: name, Email: p.Email, Groups: p.Groups,
		Local: p.Local, CSRFToken: randomToken(24), CreatedAt: now, ExpiresAt: now.Add(sessionTTL),
	})
	if err != nil {
		return err
	}
	m.setCookie(w, sessionCookie, id, sessionTTL)
	return nil
}

// Session is what Authenticate returns next to the principal.
type Session struct {
	// IDHash identifies the session without revealing the cookie value.
	IDHash    string
	CSRFToken string
	Local     bool
	ExpiresAt time.Time
}

// Authenticate resolves the session cookie of a request.
func (m *Manager) Authenticate(r *http.Request) (*access.Principal, *Session, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, nil, ErrNoSession
	}
	s, err := m.Store.GetSession(r.Context(), hashID(c.Value))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, ErrNoSession
		}
		return nil, nil, err
	}
	if time.Now().After(s.ExpiresAt) {
		_ = m.Store.DeleteSession(r.Context(), s.IDHash)
		return nil, nil, ErrNoSession
	}
	// The bootstrap admin exists only until an identity provider is configured.
	if s.Local && m.IdP != nil {
		_ = m.Store.DeleteSession(r.Context(), s.IDHash)
		return nil, nil, ErrNoSession
	}
	var p *access.Principal
	if s.Local {
		p = access.NewLocalAdmin(s.Name, m.Prefix)
	} else {
		p = access.NewPrincipal(s.Subject, s.Name, s.Name, s.Email, s.Groups, m.Prefix)
	}
	return p, &Session{IDHash: s.IDHash, CSRFToken: s.CSRFToken, Local: s.Local, ExpiresAt: s.ExpiresAt}, nil
}

// CheckCSRF validates an unsafe request that was authenticated by cookie: the
// token header must match the session, and a browser-supplied Origin must be
// the origin of the app.
func (m *Manager) CheckCSRF(r *http.Request, s *Session) bool {
	got := r.Header.Get(CSRFHeader)
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.CSRFToken)) != 1 {
		return false
	}
	return m.sameOrigin(r)
}

func (m *Manager) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	return origin == "" || origin == m.origin(r)
}

func (m *Manager) handleLogin(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if m.IdP == nil {
		m.renderLocalForm(w, http.StatusOK, next, "")
		return
	}
	cfg, _, err := m.IdP.OAuthConfig(r.Context())
	if err != nil {
		m.Log.Error("login: identity provider unavailable", "err", err)
		http.Error(w, "identity provider unavailable, try again in a moment", http.StatusServiceUnavailable)
		return
	}

	state := randomToken(24)
	f := flow{nonce: randomToken(24), verifier: oauth2.GenerateVerifier(), next: next, expires: time.Now().Add(flowTTL)}
	if !m.putFlow(state, f) {
		http.Error(w, "too many sign-ins in progress, try again in a moment", http.StatusServiceUnavailable)
		return
	}
	m.setCookie(w, flowCookie, state, flowTTL)

	http.Redirect(w, r, cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(f.verifier), oauth2.SetAuthURLParam("nonce", f.nonce)), http.StatusFound)
}

// putFlow stores a pending sign-in and reports false when the map is full.
func (m *Manager) putFlow(state string, f flow) bool {
	m.flowsMu.Lock()
	defer m.flowsMu.Unlock()
	now := time.Now()
	if now.Sub(m.swept) >= sweepEvery {
		for k, v := range m.flows {
			if now.After(v.expires) {
				delete(m.flows, k)
			}
		}
		m.swept = now
	}
	if len(m.flows) >= maxFlows {
		return false
	}
	m.flows[state] = f
	return true
}

func (m *Manager) takeFlow(state string) (flow, bool) {
	m.flowsMu.Lock()
	defer m.flowsMu.Unlock()
	f, ok := m.flows[state]
	delete(m.flows, state)
	return f, ok && time.Now().Before(f.expires)
}

func (m *Manager) handleCallback(w http.ResponseWriter, r *http.Request) {
	if m.IdP == nil {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	c, err := r.Cookie(flowCookie)
	m.clearCookie(w, flowCookie)
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		http.Error(w, "login session expired, start again", http.StatusBadRequest)
		return
	}
	f, ok := m.takeFlow(state)
	if !ok {
		http.Error(w, "login session expired, start again", http.StatusBadRequest)
		return
	}
	if e := q.Get("error"); e != "" {
		m.Log.Warn("login: identity provider returned an error", "error", e, "description", q.Get("error_description"))
		http.Error(w, "sign-in was refused by the identity provider", http.StatusUnauthorized)
		return
	}

	cfg, verifier, err := m.IdP.OAuthConfig(r.Context())
	if err != nil {
		http.Error(w, "identity provider unavailable", http.StatusServiceUnavailable)
		return
	}
	tok, err := cfg.Exchange(m.IdP.ClientContext(r.Context()), q.Get("code"), oauth2.VerifierOption(f.verifier))
	if err != nil {
		m.Log.Warn("login: code exchange failed", "err", err)
		http.Error(w, "sign-in failed", http.StatusUnauthorized)
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idToken, err := verifier.Verify(r.Context(), rawID)
	if err != nil || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(f.nonce)) != 1 {
		m.Log.Warn("login: ID token rejected", "err", err)
		http.Error(w, "sign-in failed", http.StatusUnauthorized)
		return
	}
	p, err := m.IdP.PrincipalFromIDToken(idToken)
	if err != nil {
		http.Error(w, "sign-in failed", http.StatusUnauthorized)
		return
	}
	if err := m.startSession(r.Context(), w, p); err != nil {
		m.Log.Error("login: cannot create session", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	m.Log.Info("login", "user", p.DisplayName(), "subject", p.Subject, "admin", p.IsAdmin())
	http.Redirect(w, r, f.next, http.StatusSeeOther)
}

// dummyHash makes a login for an unknown user cost as much as a wrong password.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("not-a-password"), bcrypt.DefaultCost)

func (m *Manager) handleLocal(w http.ResponseWriter, r *http.Request) {
	if m.IdP != nil {
		http.NotFound(w, r)
		return
	}
	if !m.sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if !m.limiter.allow(clientIP(r)) {
		http.Error(w, "too many attempts, wait a minute", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	user, pass, next := r.PostForm.Get("username"), r.PostForm.Get("password"), safeNext(r.PostForm.Get("next"))

	hash, err := m.Store.GetLocalUserHash(r.Context(), user)
	if err != nil {
		hash = string(dummyHash)
	}
	ok := bcrypt.CompareHashAndPassword([]byte(hash), []byte(pass)) == nil && err == nil
	if !ok {
		m.Log.Warn("login: local sign-in refused", "user", user, "remote", clientIP(r))
		m.renderLocalForm(w, http.StatusUnauthorized, next, "Wrong user name or password.")
		return
	}
	if err := m.startSession(r.Context(), w, access.NewLocalAdmin(user, m.Prefix)); err != nil {
		m.Log.Error("login: cannot create session", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	m.Log.Info("login", "user", user, "local", true)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (m *Manager) handleLogout(w http.ResponseWriter, r *http.Request) {
	_, sess, err := m.Authenticate(r)
	if err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	token := r.Header.Get(CSRFHeader)
	if token == "" {
		_ = r.ParseForm()
		token = r.PostForm.Get("csrf")
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRFToken)) != 1 || !m.sameOrigin(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = m.Store.DeleteSession(r.Context(), hashID(c.Value))
	}
	m.clearCookie(w, sessionCookie)

	dest := "/"
	if m.IdP != nil {
		if end := m.IdP.EndSessionEndpoint(r.Context()); end != "" {
			q := url.Values{"client_id": {m.IdP.Config().ClientID}, "post_logout_redirect_uri": {m.origin(r) + "/"}}
			dest = end + "?" + q.Encode()
		}
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

// EnsureBootstrapAdmin makes the local admin match the password file written
// by init. A missing file means init has not run and nothing is created.
func EnsureBootstrapAdmin(ctx context.Context, st store.Store, passwordFile string, log *slog.Logger) error {
	raw, err := os.ReadFile(passwordFile)
	if errors.Is(err, os.ErrNotExist) {
		log.Info("no bootstrap admin password file, local sign-in stays disabled", "file", passwordFile)
		return nil
	}
	if err != nil {
		return err
	}
	pw := strings.TrimSpace(string(raw))
	if pw == "" {
		return errors.New("bootstrap admin password file is empty")
	}
	if h, err := st.GetLocalUserHash(ctx, BootstrapUser); err == nil && bcrypt.CompareHashAndPassword([]byte(h), []byte(pw)) == nil {
		return nil
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return st.SetLocalUser(ctx, BootstrapUser, string(hash))
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// attemptLimiter allows a few local sign-in attempts per address and minute.
type attemptLimiter struct {
	mu   sync.Mutex
	seen map[string][]time.Time
}

const (
	maxAttempts   = 10
	attemptWindow = time.Minute
)

func (l *attemptLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string][]time.Time{}
	}
	now := time.Now()
	recent := l.seen[ip][:0]
	for _, t := range l.seen[ip] {
		if now.Sub(t) < attemptWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= maxAttempts {
		l.seen[ip] = recent
		return false
	}
	l.seen[ip] = append(recent, now)
	if len(l.seen) > 1024 {
		for k, v := range l.seen {
			if len(v) == 0 || now.Sub(v[len(v)-1]) >= attemptWindow {
				delete(l.seen, k)
			}
		}
	}
	return true
}
