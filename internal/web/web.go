// Package web builds the HTTP handler of the application.
package web

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	iapi "github.com/aiwcorpo/mcp-hub/internal/api"
	"github.com/aiwcorpo/mcp-hub/internal/calllog"
	"github.com/aiwcorpo/mcp-hub/internal/config"
	"github.com/aiwcorpo/mcp-hub/internal/conntest"
	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/intermediary"
	"github.com/aiwcorpo/mcp-hub/internal/login"
	"github.com/aiwcorpo/mcp-hub/internal/mcp"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
	"github.com/aiwcorpo/mcp-hub/internal/oauth"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/vault"
)

// Deps are the collaborators of the HTTP handler.
type Deps struct {
	Config *config.Config
	Logger *slog.Logger
	Store  store.Store
	Vault  vault.Secrets
	// Guard judges every outbound connection to servers and token endpoints.
	// Nil means the strict policy without any allowed host.
	Guard *netguard.Policy
	// IdP is nil while no identity provider is configured.
	IdP     *access.IdP
	Calls   *calllog.Recorder
	Version string
	// Now is time.Now unless a test sets it; it drives the expiry of OAuth tokens.
	Now func() time.Time
	// Ready are extra checks of /readyz, for example the OpenBao token.
	Ready []func(context.Context) error
}

// Server is the HTTP surface of the application.
type Server struct {
	handler http.Handler
	// draining ends when the shutdown begins.
	draining   context.Context
	startDrain context.CancelFunc
}

// New wires the routes.
func New(d Deps) *Server {
	s := &Server{}
	s.draining, s.startDrain = context.WithCancel(context.Background())
	cfg := d.Config

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if s.draining.Err() != nil {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		for _, check := range d.Ready {
			if err := check(ctx); err != nil {
				d.Logger.Warn("readiness check failed", "err", err)
				http.Error(w, "not ready", http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	creds := &credentials.Service{Store: d.Store, Vault: d.Vault}
	guard := d.Guard
	if guard == nil {
		guard, _ = netguard.New(netguard.Options{})
	}
	inter := &intermediary.Service{
		Tokens:  &intermediary.Tokens{HTTP: guard.Client(intermediary.FetchTimeout)},
		Secrets: creds,
	}
	oauthSvc := &oauth.Service{
		Creds: creds, HTTP: guard.Client(oauth.RequestTimeout), PublicURL: cfg.PublicURL, Log: d.Logger, Now: d.Now,
	}
	discoverer := &oauth.Discoverer{HTTP: guard.Client(oauth.RequestTimeout), AllowPlainHTTP: cfg.AllowPlainHTTPUpstream, Version: d.Version}
	loginMgr := login.New(d.Store, d.IdP, cfg.OIDC.GroupPrefix, cfg.PublicURL, d.Logger)
	loginMgr.Register(mux)

	var verifier mcp.TokenVerifier
	if d.IdP != nil {
		verifier = d.IdP
	}
	catalog := &access.Catalog{Store: d.Store}
	if d.Calls != nil {
		catalog.Admin = d.Calls.Admin
	}
	a := &iapi.API{
		Store: d.Store, Creds: creds, Login: loginMgr, Calls: d.Calls, GroupPrefix: cfg.OIDC.GroupPrefix,
		AllowPlainHTTP: cfg.AllowPlainHTTPUpstream, Guard: guard, Intermediary: inter, Version: d.Version, Log: d.Logger,
		OAuth: oauthSvc, Discoverer: discoverer,
		Tester: &conntest.Tester{Guard: guard, Intermediary: inter, PATs: creds, OAuth: oauthSvc, Catalog: catalog, Version: d.Version},
	}
	if d.IdP != nil {
		a.Verifier = d.IdP
		a.PublicClientID = cfg.OIDC.PublicClientID
	}
	a.Register(mux)

	gw := mcp.NewGateway(mcp.Gateway{
		Verifier: verifier, Servers: d.Store, PATs: creds, OAuth: oauthSvc, Intermediary: inter, Guard: guard, Catalog: catalog, Calls: d.Calls, PublicURL: cfg.PublicURL,
		Version: d.Version, Log: d.Logger,
	})
	mux.HandleFunc("/mcp", gw.ServeAggregated)
	mux.HandleFunc("/mcp/{server}", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			// An event stream has no end of its own and would hold up the
			// shutdown; clients open it again.
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			defer context.AfterFunc(s.draining, cancel)()
			r = r.WithContext(ctx)
		}
		gw.ServeServer(w, r)
	})

	mux.HandleFunc("GET /.well-known/oauth-protected-resource", protectedResource(cfg, ""))
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", protectedResource(cfg, ""))
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp/{server}", func(w http.ResponseWriter, r *http.Request) {
		protectedResource(cfg, r.PathValue("server"))(w, r)
	})

	if cfg.IdPProxyURL != nil {
		mux.Handle("/auth/", idpProxy(cfg, d.Logger))
	}

	portal := portalHandler(embeddedPortal())
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			notFound(w)
			return
		}
		portal.ServeHTTP(w, r)
	})

	s.handler = withRequestLog(d.Logger, mux)
	return s
}

// protectedResource serves RFC 9728 metadata so that an AI client finds the
// identity provider from a 401 of /mcp.
func protectedResource(cfg *config.Config, serverID string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !cfg.OIDC.Enabled() {
			http.NotFound(w, r)
			return
		}
		resource := cfg.PublicURL + "/mcp"
		if serverID != "" {
			resource += "/" + serverID
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource":                 resource,
			"authorization_servers":    []string{cfg.OIDC.Issuer},
			"bearer_methods_supported": []string{"header"},
			"resource_name":            "mcp-hub",
		})
	}
}

// idpProxy forwards the paths of the bundled Keycloak, which lives under /auth
// on the same origin so that the issuer is the public address of the app. The
// admin console and the master realm are not reachable this way.
func idpProxy(cfg *config.Config, logger *slog.Logger) http.Handler {
	target := cfg.IdPProxyURL
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetXForwarded()
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Warn("identity provider proxy failed", "err", err)
			http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.ToLower(r.URL.Path)
		if strings.HasPrefix(p, "/auth/admin") || strings.HasPrefix(p, "/auth/realms/master") {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

// SetDraining makes /readyz fail so that load balancers stop sending traffic
// before the listener closes, and ends the event streams opened with GET.
// Other requests go on.
func (s *Server) SetDraining() { s.startDrain() }
