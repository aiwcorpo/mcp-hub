package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/conntest"
	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/login"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
	"github.com/aiwcorpo/mcp-hub/internal/oauth"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

// oauthInput is the OAuth client of a server of kind oauth. The endpoints may
// be left out, the hub then discovers them from the server when it is saved.
type oauthInput struct {
	AuthorizationURL string `json:"authorizationUrl"`
	TokenURL         string `json:"tokenUrl"`
	ClientID         string `json:"clientId"`
	ClientSecret     string `json:"clientSecret"`
	// PublicClient states on update that an empty clientSecret is meant when
	// the client changes, so that an omitted secret is not read as one.
	PublicClient bool   `json:"publicClient"`
	Scope        string `json:"scope"`
	Resource     string `json:"resource"`
	// Issuer is the issuer identifier of the authorization server, optional.
	// Discovery fills it when the endpoints are left out.
	Issuer                string `json:"issuer"`
	IssParameterSupported bool   `json:"issParameterSupported"`
}

func (o *oauthInput) store() store.OAuth {
	if o == nil {
		return store.OAuth{}
	}
	return store.OAuth{
		AuthorizationURL: o.AuthorizationURL, TokenURL: o.TokenURL, ClientID: o.ClientID, Scope: o.Scope, Resource: o.Resource,
		Issuer: o.Issuer, IssParameterSupported: o.IssParameterSupported,
	}
}

type oauthBody struct {
	AuthorizationURL string `json:"authorizationUrl"`
	TokenURL         string `json:"tokenUrl"`
	ClientID         string `json:"clientId"`
	Scope            string `json:"scope"`
	Resource         string `json:"resource"`
	Issuer           string `json:"issuer"`
	// IssParameterSupported: the authorization server adds iss to its responses.
	IssParameterSupported bool `json:"issParameterSupported"`
	// RedirectURI is what the administrator registers at the authorization
	// server for this server; every server has its own.
	RedirectURI string `json:"redirectUri"`
}

func (a *API) oauthBody(serverID string, o store.OAuth) *oauthBody {
	b := &oauthBody{
		AuthorizationURL: o.AuthorizationURL, TokenURL: o.TokenURL, ClientID: o.ClientID, Scope: o.Scope, Resource: o.Resource,
		Issuer: o.Issuer, IssParameterSupported: o.IssParameterSupported,
	}
	if a.OAuth != nil {
		b.RedirectURI = a.OAuth.RedirectURL(serverID)
	}
	return b
}

func oauthDetail(o store.OAuth) map[string]any {
	if !o.Enabled() {
		return map[string]any{}
	}
	return map[string]any{
		"authorizationUrl": o.AuthorizationURL, "tokenUrl": o.TokenURL, "clientId": o.ClientID, "scope": o.Scope, "resource": o.Resource,
		"issuer": o.Issuer, "issParameterSupported": o.IssParameterSupported,
	}
}

func (a *API) validURL(raw string) bool {
	if len(raw) > maxServerURLSize {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && a.AllowPlainHTTP)
}

func (a *API) validateOAuth(in *oauthInput) (field, msg string) {
	if in == nil {
		return "oauth", "is required for credentialKind oauth"
	}
	for name, v := range map[string]string{"clientId": in.ClientID, "scope": in.Scope} {
		if len(v) > maxIntermediaryField || hasControl(v) {
			return "oauth", name + ": is too long or has control characters"
		}
	}
	if in.ClientID == "" {
		return "oauth", "clientId: is required"
	}
	if (in.AuthorizationURL == "") != (in.TokenURL == "") {
		return "oauth", "authorizationUrl and tokenUrl: give both, or neither to discover them from the server"
	}
	for name, v := range map[string]string{"authorizationUrl": in.AuthorizationURL, "tokenUrl": in.TokenURL, "resource": in.Resource} {
		if v != "" && !a.validURL(v) {
			return "oauth", name + ": must be an absolute https URL without credentials or fragment"
		}
	}
	if in.TokenURL != "" {
		// Without endpoints the issuer may still come from discovery, which
		// resolveOAuth checks again.
		if f, m := a.validateIssuer(in); f != "" {
			return f, m
		}
	}
	if in.PublicClient && in.ClientSecret != "" {
		return "oauth", "publicClient: cannot be combined with a clientSecret"
	}
	if err := credentials.ValidateOAuthClientSecret(in.ClientSecret); err != nil {
		return "oauth", "clientSecret: " + err.Error()
	}
	return "", ""
}

func (a *API) validateIssuer(in *oauthInput) (field, msg string) {
	if in.Issuer != "" {
		u, err := url.Parse(in.Issuer)
		if !a.validURL(in.Issuer) || err != nil || u.RawQuery != "" {
			return "oauth", "issuer: must be an absolute https URL without credentials, query or fragment"
		}
	}
	if in.IssParameterSupported && in.Issuer == "" {
		return "oauth", "issuer: is required when issParameterSupported is set"
	}
	return "", ""
}

// resolveOAuth fills in the endpoints of a server that has none by asking the
// server for its OAuth metadata.
func (a *API) resolveOAuth(ctx context.Context, in *serverInput) (field, msg string) {
	if in.CredentialKind != store.KindOAuth || in.OAuth.TokenURL != "" {
		return "", ""
	}
	if a.Discoverer == nil {
		return "oauth", "endpoints are required, discovery is not configured"
	}
	d, err := a.Discoverer.Discover(ctx, in.URL)
	if err != nil {
		return "oauth", "discovery failed, enter the endpoints by hand: " + describeDiscovery(err)
	}
	in.OAuth.AuthorizationURL, in.OAuth.TokenURL = d.AuthorizationURL, d.TokenURL
	if in.OAuth.Issuer == "" {
		in.OAuth.Issuer = d.Issuer
	}
	in.OAuth.IssParameterSupported = in.OAuth.IssParameterSupported || d.IssParameterSupported
	if in.OAuth.Resource == "" {
		in.OAuth.Resource = d.Resource
	}
	if in.OAuth.Scope == "" {
		in.OAuth.Scope = strings.Join(d.Scopes, " ")
	}
	return a.validateIssuer(in.OAuth)
}

func describeDiscovery(err error) string {
	var refusal *netguard.Refusal
	if errors.As(err, &refusal) {
		return conntest.Explain(err)
	}
	return err.Error()
}

// discover answers the form that adds a server: what the metadata of the
// server says, before anything is saved.
func (a *API) discover(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	var in struct {
		URL string `json:"url"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	if !a.validURL(in.URL) {
		invalidField(w, "url", "must be an absolute https URL without credentials or fragment")
		return
	}
	if a.Discoverer == nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "discovery is not configured")
		return
	}
	d, err := a.Discoverer.Discover(r.Context(), in.URL)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "discovery_failed", describeDiscovery(err))
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// requireSession resolves the portal session. Connecting an account is bound
// to the browser session that started it, so a bearer token is not enough.
func (a *API) requireSession(w http.ResponseWriter, r *http.Request) (*access.Principal, *login.Session, bool) {
	if r.Header.Get("Authorization") != "" {
		writeErr(w, http.StatusBadRequest, "session_required", "connecting an account needs the portal session, not a bearer token")
		return nil, nil, false
	}
	p, sess, err := a.Login.Authenticate(r)
	switch {
	case err == nil:
	case errors.Is(err, login.ErrNoSession):
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return nil, nil, false
	default:
		a.serverError(w, r, err)
		return nil, nil, false
	}
	if !a.Login.CheckCSRF(r, sess) {
		writeErr(w, http.StatusForbidden, "csrf", "missing or invalid CSRF token")
		return nil, nil, false
	}
	return p, sess, true
}

func (a *API) oauthServer(w http.ResponseWriter, r *http.Request, p *access.Principal) (store.Server, bool) {
	id := r.PathValue("id")
	s, err := a.Store.GetServer(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !visible(p, id)) {
		writeErr(w, http.StatusNotFound, "not_found", "no such server")
		return s, false
	}
	if err != nil {
		a.serverError(w, r, err)
		return s, false
	}
	if s.CredentialKind != store.KindOAuth || a.OAuth == nil {
		writeErr(w, http.StatusConflict, "no_oauth", "this server does not use OAuth")
		return s, false
	}
	return s, true
}

// authorize starts the connect flow and returns the address the browser opens.
func (a *API) authorize(w http.ResponseWriter, r *http.Request) {
	p, sess, ok := a.requireSession(w, r)
	if !ok {
		return
	}
	srv, ok := a.oauthServer(w, r, p)
	if !ok {
		return
	}
	u, err := a.OAuth.Begin(r.Context(), srv, p.Subject, sess.IDHash)
	if errors.Is(err, credentials.ErrBindingMismatch) {
		writeErr(w, http.StatusConflict, "secret_unbound", "the stored client secret was saved for another token URL or client id, an administrator must save the server again with the client secret")
		return
	}
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"authorizationUrl": u})
}

// Outcomes of the callback, passed to the portal page of the server in the
// query parameter oauth.
const (
	oauthConnected = "connected"
	oauthDenied    = "denied"
	oauthFailed    = "failed"
)

// handleCallback is the redirect URI of user OAuth to systems, one per server
// (/oauth/callback/<server id>).
func (a *API) handleCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if a.OAuth == nil {
		http.NotFound(w, r)
		return
	}
	p, sess, err := a.Login.Authenticate(r)
	if err != nil {
		if !errors.Is(err, login.ErrNoSession) {
			a.Log.Error("oauth callback: session lookup failed", "err", err)
		}
		http.Error(w, "Sign in to the portal in this browser and connect the account again.", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	flow, err := a.OAuth.TakeFlow(q.Get("state"), p.Subject, sess.IDHash)
	if err != nil {
		http.Error(w, "The authorization link is not valid any more. Start again from the portal.", http.StatusBadRequest)
		return
	}
	done := func(outcome string) {
		http.Redirect(w, r, "/connections/"+url.PathEscape(flow.ServerID)+"?oauth="+outcome, http.StatusFound)
	}
	// The state names the server the flow was started for. A response that
	// arrives on the redirect URI of another server was meant for another
	// authorization server and must not be exchanged here.
	if r.PathValue("id") != flow.ServerID {
		a.Log.Warn("oauth: callback on the redirect URI of another server", "flow_server", flow.ServerID, "path_server", safeLog(r.PathValue("id")), "user", p.DisplayName())
		http.Error(w, "The authorization response does not belong to this server. Start again from the portal.", http.StatusBadRequest)
		return
	}
	srv, err := a.Store.GetServer(r.Context(), flow.ServerID)
	if err != nil || srv.CredentialKind != store.KindOAuth || !visible(p, srv.ID) {
		done(oauthFailed)
		return
	}
	// The response answers the request the flow started, so the issuer rules
	// are those of that moment. An edit of them since leaves a flow nobody
	// can vouch for.
	if started := flow.Started(); started.OAuth.AuthorizationURL != srv.OAuth.AuthorizationURL || started.OAuth.Issuer != srv.OAuth.Issuer || started.OAuth.IssParameterSupported != srv.OAuth.IssParameterSupported {
		a.Log.Warn("oauth: server settings changed during the authorization", "server", srv.ID, "user", p.DisplayName())
		done(oauthFailed)
		return
	}
	if err := oauth.CheckIssuer(flow.Started(), q.Get("iss"), q.Has("iss")); err != nil {
		a.Log.Warn("oauth: authorization response refused", "server", srv.ID, "user", p.DisplayName(), "err", err, "iss", safeLog(q.Get("iss")))
		done(oauthFailed)
		return
	}

	if e := q.Get("error"); e != "" {
		a.Log.Info("oauth: authorization not granted", "server", flow.ServerID, "user", p.DisplayName(), "error", safeLog(e))
		if e == "access_denied" {
			done(oauthDenied)
		} else {
			done(oauthFailed)
		}
		return
	}
	code := q.Get("code")
	if code == "" {
		done(oauthFailed)
		return
	}
	if err := a.OAuth.Exchange(r.Context(), flow, code); err != nil {
		a.Log.Warn("oauth: code exchange failed", "server", srv.ID, "user", p.DisplayName(), "err", err)
		done(oauthFailed)
		return
	}
	a.Log.Info("credential stored", "user", p.DisplayName(), "server", srv.ID, "kind", store.KindOAuth)
	done(oauthConnected)
}

func safeLog(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
}
