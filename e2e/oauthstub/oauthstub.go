// Package oauthstub is an authorization server and an OAuth-protected MCP
// server in one handler, for tests and the development stack. The MCP server
// at /mcp is the sample server; it accepts only access tokens that the stub
// issued and answers 401 with a pointer to its protected resource metadata
// otherwise. Authorization is approved without a login page.
package oauthstub

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/aiwcorpo/mcp-hub/e2e/sample"
)

// Config of the stub.
type Config struct {
	ClientID string
	// ClientSecret is empty for a public client.
	ClientSecret string
	// RedirectURI is the only redirect URI the client may use.
	RedirectURI string
	// ExpiresIn is the lifetime announced for access tokens, in seconds. Zero means 3600.
	ExpiresIn int
	// Scope is announced in the 401 challenge and in the resource metadata.
	Scope string
	// IssParameter makes the stub announce
	// authorization_response_iss_parameter_supported and add iss (RFC 9207)
	// to every authorization response.
	IssParameter bool
}

// Stats counts what the stub did.
type Stats struct {
	CodesIssued    int `json:"codesIssued"`
	CodeGrants     int `json:"codeGrants"`
	RefreshGrants  int `json:"refreshGrants"`
	MCPAccepted    int `json:"mcpAccepted"`
	MCPRejected    int `json:"mcpRejected"`
	AccessIssued   int `json:"accessIssued"`
	RefreshRotated int `json:"refreshRotated"`
}

// Stub is an http.Handler.
type Stub struct {
	cfg Config
	mux *http.ServeMux
	mcp http.Handler

	mu           sync.Mutex
	codes        map[string]grant
	access       map[string]bool
	refresh      map[string]bool
	denyNext     bool
	issOverride  string
	dropIss      bool
	failRefresh  bool
	stats        Stats
	authorizeLog []url.Values
	tokenLog     []url.Values
	lastAccess   string
	lastRefresh  string
	lastMCP      string
}

type grant struct {
	challenge string
	redirect  string
	resource  string
}

// New builds the stub.
func New(cfg Config) *Stub {
	if cfg.ExpiresIn == 0 {
		cfg.ExpiresIn = 3600
	}
	s := &Stub{
		cfg: cfg, mux: http.NewServeMux(), mcp: sample.Handler(),
		codes: map[string]grant{}, access: map[string]bool{}, refresh: map[string]bool{},
	}
	s.mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.protectedResource)
	s.mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.metadata)
	s.mux.HandleFunc("GET /authorize", s.authorize)
	s.mux.HandleFunc("POST /token", s.token)
	s.mux.HandleFunc("/mcp", s.serveMCP)
	return s
}

func (s *Stub) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

func base(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Stub) protectedResource(w http.ResponseWriter, r *http.Request) {
	doc := map[string]any{"resource": base(r) + "/mcp", "authorization_servers": []string{base(r)}}
	if s.cfg.Scope != "" {
		doc["scopes_supported"] = strings.Fields(s.cfg.Scope)
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Stub) metadata(w http.ResponseWriter, r *http.Request) {
	doc := map[string]any{
		"issuer":                           base(r),
		"authorization_endpoint":           base(r) + "/authorize",
		"token_endpoint":                   base(r) + "/token",
		"response_types_supported":         []string{"code"},
		"grant_types_supported":            []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported": []string{"S256"},
	}
	if s.cfg.IssParameter {
		doc["authorization_response_iss_parameter_supported"] = true
	}
	writeJSON(w, http.StatusOK, doc)
}

func random(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func (s *Stub) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	s.authorizeLog = append(s.authorizeLog, q)
	deny := s.denyNext
	s.denyNext = false
	iss := s.issOverride
	if iss == "" && s.cfg.IssParameter {
		iss = base(r)
	}
	if s.dropIss {
		iss = ""
	}
	s.mu.Unlock()

	if q.Get("client_id") != s.cfg.ClientID || q.Get("redirect_uri") != s.cfg.RedirectURI {
		http.Error(w, "unknown client or redirect_uri", http.StatusBadRequest)
		return
	}
	back, _ := url.Parse(s.cfg.RedirectURI)
	out := back.Query()
	out.Set("state", q.Get("state"))
	if iss != "" {
		out.Set("iss", iss)
	}
	defer func() {
		back.RawQuery = out.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound)
	}()
	switch {
	case deny:
		out.Set("error", "access_denied")
	case q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "":
		out.Set("error", "invalid_request")
	default:
		code := random("code-")
		s.mu.Lock()
		s.codes[code] = grant{challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), resource: q.Get("resource")}
		s.stats.CodesIssued++
		s.mu.Unlock()
		out.Set("code", code)
	}
}

func oauthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func (s *Stub) authenticateClient(r *http.Request) bool {
	id, secret, ok := r.BasicAuth()
	if ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != s.cfg.ClientID {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(secret), []byte(s.cfg.ClientSecret)) == 1
}

func (s *Stub) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	s.mu.Lock()
	s.tokenLog = append(s.tokenLog, r.PostForm)
	s.mu.Unlock()
	if !s.authenticateClient(r) {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.codeGrant(w, r)
	case "refresh_token":
		s.refreshGrant(w, r)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
	}
}

func (s *Stub) issue(w http.ResponseWriter) {
	at, rt := random("at-"), random("rt-")
	s.access[at], s.refresh[rt] = true, true
	s.lastAccess, s.lastRefresh = at, rt
	s.stats.AccessIssued++
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": at, "token_type": "Bearer", "expires_in": s.cfg.ExpiresIn, "refresh_token": rt, "scope": s.cfg.Scope,
	})
}

func (s *Stub) codeGrant(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.codes[r.PostForm.Get("code")]
	delete(s.codes, r.PostForm.Get("code"))
	if !ok || g.redirect != r.PostForm.Get("redirect_uri") {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	s.stats.CodeGrants++
	s.issue(w)
}

func (s *Stub) refreshGrant(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rt := r.PostForm.Get("refresh_token")
	if s.failRefresh {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	if !s.refresh[rt] {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	// Refresh tokens rotate: a used one is dead.
	delete(s.refresh, rt)
	s.stats.RefreshGrants++
	s.stats.RefreshRotated++
	s.issue(w)
}

func (s *Stub) serveMCP(w http.ResponseWriter, r *http.Request) {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	ok := tok != "" && s.access[tok]
	s.lastMCP = tok
	if ok {
		s.stats.MCPAccepted++
	} else {
		s.stats.MCPRejected++
	}
	s.mu.Unlock()
	if !ok {
		challenge := `Bearer resource_metadata="` + base(r) + `/.well-known/oauth-protected-resource/mcp"`
		if s.cfg.Scope != "" {
			challenge += `, scope="` + s.cfg.Scope + `"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mcp.ServeHTTP(w, r)
}

// RevokeAccessTokens makes every issued access token invalid, as if the
// authorization server had expired them early. Refresh tokens stay valid.
func (s *Stub) RevokeAccessTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.access)
}

// RevokeRefreshTokens makes every issued refresh token invalid.
func (s *Stub) RevokeRefreshTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.refresh)
}

// DenyNextAuthorization makes the next authorization request end in access_denied.
func (s *Stub) DenyNextAuthorization() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.denyNext = true
}

// SetIssuer makes authorization responses carry iss=value, whatever the
// stub's own issuer is, which plays an authorization server that is not the
// one the hub was configured for. An empty value restores the default.
func (s *Stub) SetIssuer(value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issOverride = value
}

// OmitIssuer removes iss from authorization responses.
func (s *Stub) OmitIssuer(omit bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropIss = omit
}

// FailRefresh makes the token endpoint answer 503 to refresh requests.
func (s *Stub) FailRefresh(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failRefresh = fail
}

// Stats returns the counters.
func (s *Stub) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// AuthorizeRequests returns the query of every authorization request.
func (s *Stub) AuthorizeRequests() []url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]url.Values(nil), s.authorizeLog...)
}

// TokenRequests returns the form of every token request.
func (s *Stub) TokenRequests() []url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]url.Values(nil), s.tokenLog...)
}

// LastMCPToken is the bearer token of the last request to /mcp, accepted or not.
func (s *Stub) LastMCPToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastMCP
}

// LastTokens returns the access and refresh token issued last.
func (s *Stub) LastTokens() (access, refresh string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAccess, s.lastRefresh
}
