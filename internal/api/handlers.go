package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/aiwcorpo/mcp-hub/api"
	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/config"
	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/login"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

type userBody struct {
	Subject  string   `json:"subject"`
	Username string   `json:"username"`
	Name     string   `json:"name"`
	Email    string   `json:"email"`
	Admin    bool     `json:"admin"`
	Groups   []string `json:"groups"`
}

type sessionBody struct {
	Authenticated          bool      `json:"authenticated"`
	LoginURL               string    `json:"loginUrl"`
	LocalLogin             bool      `json:"localLogin"`
	AllowPlainHTTPUpstream bool      `json:"allowPlainHttpUpstream"`
	PublicClientID         string    `json:"publicClientId,omitempty"`
	CSRFToken              string    `json:"csrfToken,omitempty"`
	ExpiresAt              time.Time `json:"expiresAt,omitzero"`
	User                   *userBody `json:"user,omitempty"`
}

func (a *API) getSession(w http.ResponseWriter, r *http.Request) {
	out := sessionBody{LoginURL: "/auth/login", LocalLogin: a.Login.LocalLoginEnabled(), AllowPlainHTTPUpstream: a.AllowPlainHTTP, PublicClientID: a.PublicClientID}
	if p, sess, err := a.Login.Authenticate(r); err == nil {
		out.Authenticated = true
		out.CSRFToken = sess.CSRFToken
		out.ExpiresAt = sess.ExpiresAt
		out.User = &userBody{Subject: p.Subject, Username: p.Username, Name: p.Name, Email: p.Email, Admin: p.IsAdmin(), Groups: nonNil(p.Groups)}
	} else if !errors.Is(err, login.ErrNoSession) {
		a.Log.Error("api: session lookup failed", "err", err)
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "session store unavailable")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

type groupNames struct {
	Read        string `json:"read"`
	Write       string `json:"write"`
	Destructive string `json:"destructive"`
}

type serverBody struct {
	ID             string      `json:"id"`
	DisplayName    string      `json:"displayName"`
	URL            string      `json:"url"`
	CredentialKind string      `json:"credentialKind"`
	CreatedBy      string      `json:"createdBy"`
	CreatedAt      time.Time   `json:"createdAt"`
	UpdatedAt      time.Time   `json:"updatedAt"`
	Role           string      `json:"role"`
	Connected      bool        `json:"connected"`
	Groups         *groupNames `json:"groups,omitempty"`
	// Intermediary is shown to administrators, without the client secret.
	Intermediary *intermediaryBody `json:"intermediary,omitempty"`
	// OAuth is shown to administrators, without the client secret.
	OAuth *oauthBody `json:"oauth,omitempty"`
}

type intermediaryBody struct {
	TokenURL string `json:"tokenUrl"`
	ClientID string `json:"clientId"`
	Scope    string `json:"scope"`
	Audience string `json:"audience"`
}

func (a *API) toBody(s store.Server, p *access.Principal, connected map[string]bool) serverBody {
	b := serverBody{
		ID: s.ID, DisplayName: s.DisplayName, URL: s.URL, CredentialKind: s.CredentialKind, CreatedBy: s.CreatedBy,
		CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt, Role: p.RoleFor(s.ID).String(), Connected: connected[s.ID],
	}
	if p.IsAdmin() {
		g := access.GroupNames(a.GroupPrefix, s.ID)
		b.Groups = &groupNames{Read: g[0], Write: g[1], Destructive: g[2]}
		if i := s.Intermediary; i.Enabled() {
			b.Intermediary = &intermediaryBody{TokenURL: i.TokenURL, ClientID: i.ClientID, Scope: i.Scope, Audience: i.Audience}
		}
		if s.OAuth.Enabled() {
			b.OAuth = a.oauthBody(s.ID, s.OAuth)
		}
	}
	return b
}

func (a *API) connectedSet(r *http.Request, p *access.Principal) (map[string]bool, error) {
	refs, err := a.Creds.Connections(r.Context(), p.Subject)
	if err != nil {
		return nil, err
	}
	m := make(map[string]bool, len(refs))
	for _, ref := range refs {
		m[ref.ServerID] = true
	}
	return m, nil
}

func visible(p *access.Principal, serverID string) bool {
	return p.IsAdmin() || p.RoleFor(serverID) != access.RoleNone
}

func (a *API) listServers(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authenticate(w, r)
	if !ok {
		return
	}
	all, err := a.Store.ListServers(r.Context())
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	connected, err := a.connectedSet(r, p)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	out := make([]serverBody, 0, len(all))
	for _, s := range all {
		if visible(p, s.ID) {
			out = append(out, a.toBody(s, p, connected))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (a *API) getServer(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authenticate(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	s, err := a.Store.GetServer(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !visible(p, id)) {
		writeErr(w, http.StatusNotFound, "not_found", "no such server")
		return
	}
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	connected, err := a.connectedSet(r, p)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.toBody(s, p, connected))
}

func (a *API) createServer(w http.ResponseWriter, r *http.Request) {
	p, ok := a.requireAdmin(w, r)
	if !ok {
		return
	}
	var in serverInput
	if !decodeBody(w, r, &in) {
		return
	}
	if !config.ServerIDPattern.MatchString(in.ID) {
		invalidField(w, "id", "must match "+config.ServerIDPattern.String())
		return
	}
	if f, msg := a.validate(in); f != "" {
		invalidField(w, f, msg)
		return
	}
	if f, msg := a.resolveOAuth(r.Context(), &in); f != "" {
		invalidField(w, f, msg)
		return
	}
	if f, msg := a.validateAddresses(r, in); f != "" {
		invalidField(w, f, msg)
		return
	}
	if in.Intermediary != nil {
		if err := credentials.ValidateIntermediarySecret(in.Intermediary.ClientSecret); err != nil {
			invalidField(w, "intermediary", "clientSecret: "+err.Error())
			return
		}
	}
	srv := store.Server{
		ID: in.ID, DisplayName: strings.TrimSpace(in.DisplayName), URL: in.URL, CredentialKind: in.CredentialKind,
		Intermediary: in.Intermediary.store(), CreatedBy: p.DisplayName(),
	}
	if in.CredentialKind == store.KindOAuth {
		srv.OAuth = in.OAuth.store()
	}
	detail := map[string]any{"url": srv.URL, "credentialKind": srv.CredentialKind, "displayName": srv.DisplayName}
	if srv.Intermediary.Enabled() {
		detail["intermediary"] = intermediaryDetail(srv.Intermediary)
	}
	if srv.OAuth.Enabled() {
		detail["oauth"] = oauthDetail(srv.OAuth)
	}
	audit := a.audit(p, "server.create", srv.ID, detail)
	created, err := a.Store.CreateServer(r.Context(), srv, audit)
	if errors.Is(err, store.ErrExists) {
		writeErr(w, http.StatusConflict, "exists", "a server with this id already exists")
		return
	}
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	if srv.Intermediary.Enabled() {
		// The secret goes in after the row, because the secret of an existing
		// server with the same id must not be overwritten by a create that fails.
		if err := a.Creds.PutIntermediarySecret(r.Context(), created, in.Intermediary.ClientSecret); err != nil {
			_ = a.Store.DeleteServer(r.Context(), srv.ID, a.audit(p, "server.create_rolled_back", srv.ID, nil))
			a.serverError(w, r, err)
			return
		}
		a.forgetToken(srv.ID)
	}
	if srv.OAuth.Enabled() {
		if err := a.Creds.PutOAuthClientSecret(r.Context(), created, in.OAuth.ClientSecret); err != nil {
			_ = a.Store.DeleteServer(r.Context(), srv.ID, a.audit(p, "server.create_rolled_back", srv.ID, nil))
			a.serverError(w, r, err)
			return
		}
	}
	a.Calls.Admin(audit)
	writeJSON(w, http.StatusCreated, a.toBody(created, p, nil))
}

func (a *API) updateServer(w http.ResponseWriter, r *http.Request) {
	p, ok := a.requireAdmin(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in serverInput
	if !decodeBody(w, r, &in) {
		return
	}
	if in.ID != "" && in.ID != id {
		invalidField(w, "id", "cannot change, group names depend on it")
		return
	}
	if f, msg := a.validate(in); f != "" {
		invalidField(w, f, msg)
		return
	}
	old, err := a.Store.GetServer(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no such server")
		return
	}
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	if f, msg := a.resolveOAuth(r.Context(), &in); f != "" {
		invalidField(w, f, msg)
		return
	}
	if f, msg := a.validateAddresses(r, in); f != "" {
		invalidField(w, f, msg)
		return
	}
	if old.CredentialKind == store.KindOAuth && old.OAuth.Issuer != "" && (in.OAuth == nil || in.OAuth.Issuer == "") {
		// A client that predates the field sends it empty. The edit is
		// audited, the log says what protection it dropped.
		a.Log.Warn("oauth: issuer check removed by a server update", "server", id)
	}
	newInter := in.Intermediary.store()
	var newOAuth store.OAuth
	if in.CredentialKind == store.KindOAuth {
		newOAuth = in.OAuth.store()
	}
	newSecret := ""
	originChanged := !sameOrigin(old.URL, in.URL)
	interEndpointChanged := false
	if in.Intermediary != nil {
		newSecret = in.Intermediary.ClientSecret
		endpointChanged := !old.Intermediary.Enabled() || originChanged || old.Intermediary.TokenURL != newInter.TokenURL || old.Intermediary.ClientID != newInter.ClientID
		interEndpointChanged = endpointChanged
		switch {
		case newSecret == "" && endpointChanged:
			invalidField(w, "intermediary", "clientSecret: required when the server URL host, the token URL or the client id is new or changed")
			return
		case newSecret != "":
			if err := credentials.ValidateIntermediarySecret(newSecret); err != nil {
				invalidField(w, "intermediary", "clientSecret: "+err.Error())
				return
			}
		}
	}
	// Tokens belong to the origin and to the client they were issued for;
	// sending them to another host would hand them to whoever runs it.
	clientChanged := old.OAuth.TokenURL != newOAuth.TokenURL || old.OAuth.ClientID != newOAuth.ClientID
	if newOAuth.Enabled() && old.OAuth.Enabled() && clientChanged && in.OAuth.ClientSecret == "" && !in.OAuth.PublicClient {
		invalidField(w, "oauth", "clientSecret: required when the token URL or the client id changed, or set publicClient for a client without a secret")
		return
	}
	if old.CredentialKind != in.CredentialKind || originChanged || clientChanged {
		if err := a.Creds.DeleteAllForServer(r.Context(), id); err != nil {
			a.serverError(w, r, err)
			return
		}
	}
	// The old client secret goes before the row changes: if writing the new
	// one fails after the commit, the hub then has no secret for the new
	// token URL instead of sending the old one there.
	if old.OAuth.Enabled() && (clientChanged || !newOAuth.Enabled() || in.OAuth.PublicClient) {
		if err := a.Creds.DeleteOAuthClientSecret(r.Context(), id); err != nil {
			a.serverError(w, r, err)
			return
		}
	}
	// The same holds for the intermediary secret and its token endpoint.
	if old.Intermediary.Enabled() && (interEndpointChanged || !newInter.Enabled()) {
		if err := a.Creds.DeleteIntermediarySecret(r.Context(), id); err != nil {
			a.serverError(w, r, err)
			return
		}
		a.forgetToken(id)
	}
	srv := store.Server{ID: id, DisplayName: strings.TrimSpace(in.DisplayName), URL: in.URL, CredentialKind: in.CredentialKind, Intermediary: newInter, OAuth: newOAuth}
	changes := map[string]any{}
	if old.Intermediary != newInter {
		changes["intermediary"] = map[string]any{"from": intermediaryDetail(old.Intermediary), "to": intermediaryDetail(newInter)}
	}
	if newSecret != "" {
		changes["intermediarySecretReplaced"] = true
	}
	if old.OAuth != newOAuth {
		changes["oauth"] = map[string]any{"from": oauthDetail(old.OAuth), "to": oauthDetail(newOAuth)}
	}
	if old.DisplayName != srv.DisplayName {
		changes["displayName"] = map[string]string{"from": old.DisplayName, "to": srv.DisplayName}
	}
	if old.URL != srv.URL {
		changes["url"] = map[string]string{"from": old.URL, "to": srv.URL}
	}
	if old.CredentialKind != srv.CredentialKind {
		changes["credentialKind"] = map[string]string{"from": old.CredentialKind, "to": srv.CredentialKind}
	}
	if originChanged || clientChanged {
		changes["credentialsDeleted"] = true
	}
	audit := a.audit(p, "server.update", id, changes)
	updated, err := a.Store.UpdateServer(r.Context(), srv, audit)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no such server")
		return
	}
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	// Runs before anything below can fail and return, on a context that a
	// client disconnect cannot cancel.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	if old.CredentialKind != in.CredentialKind || originChanged || clientChanged {
		// Second pass after the commit: a token stored between the first
		// deletion and the commit is removed here, and one stored after this
		// is refused by the check in putCredential.
		if err := a.Creds.DeleteAllForServer(cleanupCtx, id); err != nil {
			a.Log.Error("api: credentials of a changed server left behind", "server", id, "err", err)
		}
	}
	if newSecret != "" {
		// Written only after the row is committed, so a failed update never
		// leaves the new secret next to the old token URL.
		if err := a.Creds.PutIntermediarySecret(r.Context(), updated, newSecret); err != nil {
			a.forgetToken(id)
			a.serverError(w, r, err)
			return
		}
	}
	switch {
	case newOAuth.Enabled() && (clientChanged || in.OAuth.ClientSecret != ""):
		// A changed client takes its secret from this request, an empty one
		// meaning a public client; an unchanged client keeps its secret unless
		// a new one is sent.
		if err := a.Creds.PutOAuthClientSecret(r.Context(), updated, in.OAuth.ClientSecret); err != nil {
			a.serverError(w, r, err)
			return
		}
	}
	a.forgetToken(id)
	a.Calls.Admin(audit)
	connected, _ := a.connectedSet(r, p)
	writeJSON(w, http.StatusOK, a.toBody(updated, p, connected))
}

func intermediaryDetail(i store.Intermediary) map[string]string {
	if !i.Enabled() {
		return map[string]string{}
	}
	return map[string]string{"tokenUrl": i.TokenURL, "clientId": i.ClientID, "scope": i.Scope, "audience": i.Audience}
}

func (a *API) forgetToken(serverID string) {
	if a.Intermediary != nil {
		a.Intermediary.Forget(serverID)
	}
}

// testServer runs the connection test as the administrator who asked.
func (a *API) testServer(w http.ResponseWriter, r *http.Request) {
	p, ok := a.requireAdmin(w, r)
	if !ok {
		return
	}
	srv, err := a.Store.GetServer(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no such server")
		return
	}
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	if a.Tester == nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "the connection test is not configured")
		return
	}
	res := a.Tester.Run(r.Context(), srv, p.Subject)
	a.Log.Info("connection test", "server", srv.ID, "user", p.DisplayName(), "ok", res.OK, "failure", res.Failure)
	writeJSON(w, http.StatusOK, res)
}

func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

func (a *API) deleteServer(w http.ResponseWriter, r *http.Request) {
	p, ok := a.requireAdmin(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := a.Store.GetServer(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no such server")
		return
	} else if err != nil {
		a.serverError(w, r, err)
		return
	}
	if err := a.Creds.DeleteAllForServer(r.Context(), id); err != nil {
		a.serverError(w, r, err)
		return
	}
	if err := a.Creds.DeleteIntermediarySecret(r.Context(), id); err != nil {
		a.serverError(w, r, err)
		return
	}
	if err := a.Creds.DeleteOAuthClientSecret(r.Context(), id); err != nil {
		a.serverError(w, r, err)
		return
	}
	a.forgetToken(id)
	audit := a.audit(p, "server.delete", id, nil)
	if err := a.Store.DeleteServer(r.Context(), id, audit); err != nil && !errors.Is(err, store.ErrNotFound) {
		a.serverError(w, r, err)
		return
	}
	a.Calls.Admin(audit)
	w.WriteHeader(http.StatusNoContent)
}

// credentialServer loads the server of a credential route and checks that the
// caller may connect an account to it and that its credential kind is one of
// kinds.
func (a *API) credentialServer(w http.ResponseWriter, r *http.Request, kinds ...string) (*access.Principal, store.Server, bool) {
	p, ok := a.authenticate(w, r)
	if !ok {
		return nil, store.Server{}, false
	}
	id := r.PathValue("id")
	s, err := a.Store.GetServer(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !visible(p, id)) {
		writeErr(w, http.StatusNotFound, "not_found", "no such server")
		return nil, s, false
	}
	if err != nil {
		a.serverError(w, r, err)
		return nil, s, false
	}
	if !slices.Contains(kinds, s.CredentialKind) {
		writeErr(w, http.StatusConflict, "no_pat", "this server does not use "+credentialNoun(kinds))
		return nil, s, false
	}
	return p, s, true
}

func credentialNoun(kinds []string) string {
	if len(kinds) == 1 && kinds[0] == store.KindPAT {
		return "personal access tokens"
	}
	return "personal access tokens or OAuth"
}

type credentialBody struct {
	Kind      string    `json:"kind"`
	Connected bool      `json:"connected"`
	UpdatedAt time.Time `json:"updatedAt,omitzero"`
}

func (a *API) getCredential(w http.ResponseWriter, r *http.Request) {
	p, s, ok := a.credentialServer(w, r, store.KindPAT, store.KindOAuth)
	if !ok {
		return
	}
	ref, err := a.Creds.Status(r.Context(), p.Subject, s.ID)
	switch {
	case errors.Is(err, credentials.ErrNotConnected):
		writeJSON(w, http.StatusOK, credentialBody{Kind: s.CredentialKind})
	case err != nil:
		a.serverError(w, r, err)
	default:
		writeJSON(w, http.StatusOK, credentialBody{Kind: s.CredentialKind, Connected: true, UpdatedAt: ref.UpdatedAt})
	}
}

func (a *API) putCredential(w http.ResponseWriter, r *http.Request) {
	p, s, ok := a.credentialServer(w, r, store.KindPAT)
	if !ok {
		return
	}
	var in struct {
		Token string `json:"token"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	if err := credentials.ValidatePAT(in.Token); err != nil {
		invalidField(w, "token", err.Error())
		return
	}
	if err := a.Creds.PutPAT(r.Context(), p.Subject, s, in.Token); err != nil {
		a.serverError(w, r, err)
		return
	}
	// An administrator may have moved the server to another origin or kind
	// while the token was being stored; updateServer deletes credentials
	// before its commit, so a token written in between would outlive it.
	// A client that disconnects now must not skip the check and the cleanup.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	cur, err := a.Store.GetServer(ctx, s.ID)
	if err != nil || cur.CredentialKind != store.KindPAT || !sameOrigin(cur.URL, s.URL) {
		if derr := a.Creds.Delete(ctx, p.Subject, s.ID); derr != nil {
			a.Log.Error("api: token stored for a changed server left behind", "server", s.ID, "err", derr)
		}
		writeErr(w, http.StatusConflict, "conflict", "the server changed while the token was stored; check it and store the token again")
		return
	}
	a.Log.Info("credential stored", "user", p.DisplayName(), "server", s.ID, "kind", store.KindPAT)
	ref, err := a.Creds.Status(r.Context(), p.Subject, s.ID)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, credentialBody{Kind: store.KindPAT, Connected: true, UpdatedAt: ref.UpdatedAt})
}

func (a *API) deleteCredential(w http.ResponseWriter, r *http.Request) {
	p, s, ok := a.credentialServer(w, r, store.KindPAT, store.KindOAuth)
	if !ok {
		return
	}
	if err := a.Creds.Delete(r.Context(), p.Subject, s.ID); err != nil {
		a.serverError(w, r, err)
		return
	}
	a.Log.Info("credential removed", "user", p.DisplayName(), "server", s.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) listConnections(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authenticate(w, r)
	if !ok {
		return
	}
	refs, err := a.Creds.Connections(r.Context(), p.Subject)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	type item struct {
		ServerID   string    `json:"serverId"`
		ServerName string    `json:"serverName"`
		Kind       string    `json:"kind"`
		UpdatedAt  time.Time `json:"updatedAt"`
	}
	out := make([]item, 0, len(refs))
	for _, ref := range refs {
		s, err := a.Store.GetServer(r.Context(), ref.ServerID)
		if err != nil {
			continue
		}
		out = append(out, item{ServerID: ref.ServerID, ServerName: s.DisplayName, Kind: ref.Kind, UpdatedAt: ref.UpdatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (a *API) listCallLog(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	limit := int(queryInt(r, "limit"))
	calls, err := a.Store.ListCalls(r.Context(), store.CallFilter{
		ServerID: r.URL.Query().Get("server"), UserSub: r.URL.Query().Get("user"), BeforeID: queryInt(r, "before"), Limit: limit,
	})
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	type item struct {
		ID         int64     `json:"id"`
		At         time.Time `json:"at"`
		UserSub    string    `json:"userSub"`
		UserName   string    `json:"userName"`
		ServerID   string    `json:"serverId"`
		Tool       string    `json:"tool"`
		Class      string    `json:"class"`
		Status     string    `json:"status"`
		DurationMS int64     `json:"durationMs"`
		RequestID  string    `json:"requestId"`
		ArgsSHA256 string    `json:"argsSha256"`
	}
	out := make([]item, 0, len(calls))
	for _, c := range calls {
		out = append(out, item{c.ID, c.At, c.UserSub, c.UserName, c.ServerID, c.Tool, c.Class, c.Status, c.DurationMS, c.RequestID, c.ArgsSHA256})
	}
	var next int64
	if len(calls) == store.ClampLimit(limit) {
		next = calls[len(calls)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "next": next})
}

func (a *API) listAdminLog(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	limit := int(queryInt(r, "limit"))
	entries, err := a.Store.ListAdmin(r.Context(), queryInt(r, "before"), limit)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	type item struct {
		ID         int64          `json:"id"`
		At         time.Time      `json:"at"`
		ActorSub   string         `json:"actorSub"`
		ActorName  string         `json:"actorName"`
		Action     string         `json:"action"`
		TargetType string         `json:"targetType"`
		TargetID   string         `json:"targetId"`
		Detail     map[string]any `json:"detail"`
	}
	out := make([]item, 0, len(entries))
	for _, e := range entries {
		out = append(out, item{e.ID, e.At, e.ActorSub, e.ActorName, e.Action, e.TargetType, e.TargetID, nonNilMap(e.Detail)})
	}
	var next int64
	if len(entries) == store.ClampLimit(limit) {
		next = entries[len(entries)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "next": next})
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func (a *API) getOpenAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(spec.OpenAPI)
}
