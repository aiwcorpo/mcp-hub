// Package intermediary is a stub of the gateway that sits in front of an MCP
// server in some deployments (Kong, for instance). It has an OAuth token
// endpoint with client credentials and a route that forwards MCP traffic to a
// backend. It accepts only a bearer token that it issued, and it moves the
// user's credential from X-MCP-Credential into Authorization, which is the
// shape a backend that wants a PAT expects.
package intermediary

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"sync/atomic"
)

// Config of the stub.
type Config struct {
	ClientID     string
	ClientSecret string
	// Backend is the MCP endpoint that requests are forwarded to.
	Backend *url.URL
	// ExpiresIn is the lifetime announced for tokens, in seconds. Zero means 300.
	ExpiresIn int
}

// Stats counts what the stub did.
type Stats struct {
	TokensIssued int64 `json:"tokensIssued"`
	Forwarded    int64 `json:"forwarded"`
	Rejected     int64 `json:"rejected"`
}

// Stub is an http.Handler.
type Stub struct {
	cfg   Config
	mux   *http.ServeMux
	proxy *httputil.ReverseProxy

	mu     sync.Mutex
	tokens map[string]bool

	issued, forwarded, rejected atomic.Int64
}

// New builds the stub.
func New(cfg Config) *Stub {
	if cfg.ExpiresIn == 0 {
		cfg.ExpiresIn = 300
	}
	s := &Stub{cfg: cfg, tokens: map[string]bool{}}
	s.proxy = &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.URL.Path, pr.Out.URL.RawPath = cfg.Backend.Scheme, cfg.Backend.Host, cfg.Backend.Path, cfg.Backend.RawPath
			pr.Out.Host = cfg.Backend.Host
			credential := pr.In.Header.Get("X-MCP-Credential")
			pr.Out.Header.Del("X-MCP-Credential")
			pr.Out.Header.Del("X-MCP-Credential-Type")
			pr.Out.Header.Set("Authorization", "Bearer "+credential)
		},
	}
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("POST /oauth/token", s.token)
	s.mux.HandleFunc("/mcp", s.forward)
	s.mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Stats())
	})
	s.mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, _ *http.Request) {
		s.Revoke()
		w.WriteHeader(http.StatusNoContent)
	})
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return s
}

func (s *Stub) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// Stats returns the counters.
func (s *Stub) Stats() Stats {
	return Stats{TokensIssued: s.issued.Load(), Forwarded: s.forwarded.Load(), Rejected: s.rejected.Load()}
}

// Revoke makes every issued token invalid, as an expiry on the intermediary's
// side would.
func (s *Stub) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.tokens)
}

func jsonError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func (s *Stub) token(w http.ResponseWriter, r *http.Request) {
	id, secret, ok := r.BasicAuth()
	if !ok || subtle.ConstantTimeCompare([]byte(id), []byte(s.cfg.ClientID)) != 1 || subtle.ConstantTimeCompare([]byte(secret), []byte(s.cfg.ClientSecret)) != 1 {
		jsonError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" {
		jsonError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	tok := "stub-" + hex.EncodeToString(raw)
	s.mu.Lock()
	s.tokens[tok] = true
	s.mu.Unlock()
	s.issued.Add(1)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": s.cfg.ExpiresIn})
}

func (s *Stub) forward(w http.ResponseWriter, r *http.Request) {
	bearer := r.Header.Get("Authorization")
	if len(bearer) < 8 || bearer[:7] != "Bearer " {
		s.reject(w, http.StatusUnauthorized, "missing_token")
		return
	}
	s.mu.Lock()
	valid := s.tokens[bearer[7:]]
	s.mu.Unlock()
	switch {
	case !valid:
		s.reject(w, http.StatusUnauthorized, "invalid_token")
	case r.Header.Get("X-MCP-Credential") == "" || r.Header.Get("X-MCP-Credential-Type") != "user-secret":
		s.reject(w, http.StatusBadRequest, "missing_user_credential")
	default:
		s.forwarded.Add(1)
		s.proxy.ServeHTTP(w, r)
	}
}

func (s *Stub) reject(w http.ResponseWriter, status int, code string) {
	s.rejected.Add(1)
	w.Header().Set("WWW-Authenticate", "Bearer error=\""+code+"\"")
	jsonError(w, status, code)
}
