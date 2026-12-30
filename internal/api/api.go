// Package api implements the REST API of the portal described in
// api/openapi.yaml.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/calllog"
	"github.com/aiwcorpo/mcp-hub/internal/conntest"
	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/intermediary"
	"github.com/aiwcorpo/mcp-hub/internal/login"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
	"github.com/aiwcorpo/mcp-hub/internal/oauth"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

const (
	maxBodyBytes     = 64 << 10
	maxDisplayName   = 100
	maxServerURLSize = 2048
)

// TokenVerifier validates a bearer token of the IdP, so that scripts can use
// the API with the same token as AI clients. Nil when there is no IdP.
type TokenVerifier interface {
	VerifyAccessToken(ctx context.Context, raw string) (*access.Principal, error)
}

// API holds what the handlers need.
type API struct {
	Store          store.Store
	Creds          *credentials.Service
	Login          *login.Manager
	Verifier       TokenVerifier
	Calls          *calllog.Recorder
	GroupPrefix    string
	AllowPlainHTTP bool
	// PublicClientID is the client id AI clients sign in with, shown in the
	// portal snippets. Empty without an IdP.
	PublicClientID string
	// Guard refuses servers and token endpoints at addresses the hub may not
	// connect to, so that the mistake shows when they are saved. Nil skips the check.
	Guard        *netguard.Policy
	Intermediary *intermediary.Service
	// OAuth and Discoverer serve servers of kind oauth.
	OAuth      *oauth.Service
	Discoverer *oauth.Discoverer
	Tester     *conntest.Tester
	Version    string
	Log        *slog.Logger
}

// Route is one method and path of the API, as written in the OpenAPI document
// ("/api/v1/servers/{id}").
type Route struct {
	Method string
	Path   string
}

type route struct {
	Route
	handler func(*API, http.ResponseWriter, *http.Request)
}

var routes = []route{
	{Route{"GET", "/api/v1/openapi.yaml"}, (*API).getOpenAPI},
	{Route{"GET", "/api/v1/session"}, (*API).getSession},
	{Route{"GET", "/api/v1/servers"}, (*API).listServers},
	{Route{"POST", "/api/v1/servers"}, (*API).createServer},
	{Route{"GET", "/api/v1/servers/{id}"}, (*API).getServer},
	{Route{"PUT", "/api/v1/servers/{id}"}, (*API).updateServer},
	{Route{"DELETE", "/api/v1/servers/{id}"}, (*API).deleteServer},
	{Route{"POST", "/api/v1/servers/{id}/test"}, (*API).testServer},
	{Route{"GET", "/api/v1/servers/{id}/tools"}, (*API).listTools},
	{Route{"PUT", "/api/v1/servers/{id}/tools/{tool}/class"}, (*API).setToolClass},
	{Route{"DELETE", "/api/v1/servers/{id}/tools/{tool}/class"}, (*API).clearToolClass},
	{Route{"GET", "/api/v1/servers/{id}/credential"}, (*API).getCredential},
	{Route{"PUT", "/api/v1/servers/{id}/credential"}, (*API).putCredential},
	{Route{"DELETE", "/api/v1/servers/{id}/credential"}, (*API).deleteCredential},
	{Route{"POST", "/api/v1/oauth/discovery"}, (*API).discover},
	{Route{"POST", "/api/v1/servers/{id}/oauth/authorize"}, (*API).authorize},
	{Route{"GET", "/api/v1/connections"}, (*API).listConnections},
	{Route{"GET", "/api/v1/call-log"}, (*API).listCallLog},
	{Route{"GET", "/api/v1/admin-log"}, (*API).listAdminLog},
}

// Routes lists every route, for the test that compares it with the OpenAPI document.
func Routes() []Route {
	out := make([]Route, len(routes))
	for i, r := range routes {
		out[i] = r.Route
	}
	return out
}

// Register adds the API to mux.
func (a *API) Register(mux *http.ServeMux) {
	for _, r := range routes {
		h := r.handler
		mux.HandleFunc(r.Method+" "+r.Path, func(w http.ResponseWriter, req *http.Request) { h(a, w, req) })
	}
	mux.HandleFunc("GET "+oauth.CallbackPath+"/{id}", a.handleCallback)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not_found", "no such API route")
	})
}

type errorBody struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{Error: msg, Code: code})
}

func (a *API) serverError(w http.ResponseWriter, r *http.Request, err error) {
	a.Log.Error("api: request failed", "method", r.Method, "path", r.URL.Path, "request_id", r.Header.Get("X-Request-Id"), "err", err)
	writeErr(w, http.StatusInternalServerError, "internal", "internal error")
}

// authenticate resolves the caller from a bearer token or the session cookie.
// A refusal is written here and ok is false.
func (a *API) authenticate(w http.ResponseWriter, r *http.Request) (*access.Principal, bool) {
	p, err := a.resolve(r)
	switch {
	case err == nil:
		return p, true
	case errors.Is(err, errForbiddenCSRF):
		writeErr(w, http.StatusForbidden, "csrf", "missing or invalid CSRF token")
	case errors.Is(err, access.ErrInvalidToken), errors.Is(err, login.ErrNoSession):
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
	default:
		a.Log.Error("api: authentication failed", "err", err)
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "authentication is unavailable")
	}
	return nil, false
}

var errForbiddenCSRF = errors.New("csrf")

func (a *API) resolve(r *http.Request) (*access.Principal, error) {
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, raw, _ := strings.Cut(h, " ")
		if !strings.EqualFold(scheme, "Bearer") || a.Verifier == nil {
			return nil, access.ErrInvalidToken
		}
		return a.Verifier.VerifyAccessToken(r.Context(), strings.TrimSpace(raw))
	}
	p, sess, err := a.Login.Authenticate(r)
	if err != nil {
		return nil, err
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		if !a.Login.CheckCSRF(r, sess) {
			return nil, errForbiddenCSRF
		}
	}
	return p, nil
}

func (a *API) requireAdmin(w http.ResponseWriter, r *http.Request) (*access.Principal, bool) {
	p, ok := a.authenticate(w, r)
	if !ok {
		return nil, false
	}
	if !p.IsAdmin() {
		writeErr(w, http.StatusForbidden, "forbidden", "administrator rights required")
		return nil, false
	}
	return p, true
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		writeErr(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "request body too large")
			return false
		}
		writeErr(w, http.StatusBadRequest, "invalid_request", "malformed JSON body: "+err.Error())
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid_request", "unexpected data after the JSON body")
		return false
	}
	return true
}

func queryInt(r *http.Request, name string) int64 {
	n, _ := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
	if n < 0 {
		return 0
	}
	return n
}

// queryLimit reads the page size at 32 bits, so the conversion to int cannot
// wrap: a larger value comes back as the int32 maximum and is clamped.
func queryLimit(r *http.Request) int {
	n, _ := strconv.ParseInt(r.URL.Query().Get("limit"), 10, 32)
	return store.ClampLimit(int(n))
}

func (a *API) audit(p *access.Principal, action, targetID string, detail map[string]any) store.AdminEntry {
	return store.AdminEntry{ActorSub: p.Subject, ActorName: p.DisplayName(), Action: action, TargetType: "server", TargetID: targetID, Detail: detail}
}

var displayNameBad = regexp.MustCompile(`[\x00-\x1f\x7f]`)

type serverInput struct {
	ID             string             `json:"id"`
	DisplayName    string             `json:"displayName"`
	URL            string             `json:"url"`
	CredentialKind string             `json:"credentialKind"`
	Intermediary   *intermediaryInput `json:"intermediary"`
	OAuth          *oauthInput        `json:"oauth"`
}

// intermediaryInput is the client-credentials configuration of an
// intermediary. The secret is write-only.
type intermediaryInput struct {
	TokenURL     string `json:"tokenUrl"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	Scope        string `json:"scope"`
	Audience     string `json:"audience"`
}

func (i *intermediaryInput) store() store.Intermediary {
	if i == nil {
		return store.Intermediary{}
	}
	return store.Intermediary{TokenURL: i.TokenURL, ClientID: i.ClientID, Scope: i.Scope, Audience: i.Audience}
}

// validate checks the fields shared by create and update.
func (a *API) validate(in serverInput) (field, msg string) {
	name := strings.TrimSpace(in.DisplayName)
	switch {
	case name == "" || len(name) > maxDisplayName || displayNameBad.MatchString(name):
		return "displayName", "must be 1 to 100 characters without control characters"
	}
	if len(in.URL) > maxServerURLSize {
		return "url", "is too long"
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return "url", "must be an absolute URL without credentials, query or fragment"
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !a.AllowPlainHTTP {
			return "url", "http servers are refused, set MCP_HUB_ALLOW_PLAIN_HTTP_UPSTREAM=true to allow them for testing"
		}
	default:
		return "url", "must use https"
	}
	switch in.CredentialKind {
	case store.KindPAT:
	case store.KindNone:
		if in.Intermediary == nil && !a.AllowPlainHTTP {
			return "credentialKind", "servers without credentials are refused unless they sit behind an intermediary, set MCP_HUB_ALLOW_PLAIN_HTTP_UPSTREAM=true to allow them for testing"
		}
	case store.KindOAuth:
		if f, m := a.validateOAuth(in.OAuth); f != "" {
			return f, m
		}
	default:
		return "credentialKind", `must be "pat", "oauth" or "none"`
	}
	if in.Intermediary != nil {
		return a.validateIntermediary(*in.Intermediary)
	}
	return "", ""
}

const maxIntermediaryField = 512

func hasControl(s string) bool { return displayNameBad.MatchString(s) }

func (a *API) validateIntermediary(in intermediaryInput) (field, msg string) {
	if len(in.TokenURL) > maxServerURLSize {
		return "intermediary", "tokenUrl: is too long"
	}
	u, err := url.Parse(in.TokenURL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "intermediary", "tokenUrl: must be an absolute URL without credentials or fragment"
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && a.AllowPlainHTTP:
	default:
		return "intermediary", "tokenUrl: must use https, the client secret goes there"
	}
	for name, v := range map[string]string{"clientId": in.ClientID, "scope": in.Scope, "audience": in.Audience} {
		if len(v) > maxIntermediaryField || hasControl(v) {
			return "intermediary", name + ": is too long or has control characters"
		}
	}
	if in.ClientID == "" {
		return "intermediary", "clientId: is required"
	}
	return "", ""
}

// validateAddresses refuses URLs whose address the hub may not connect to. A
// name that does not resolve yet passes, the connection test reports it.
func (a *API) validateAddresses(r *http.Request, in serverInput) (field, msg string) {
	if a.Guard == nil {
		return "", ""
	}
	check := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		var refusal *netguard.Refusal
		if err := a.Guard.Check(r.Context(), u.Hostname()); errors.As(err, &refusal) {
			return conntest.Explain(err)
		}
		return ""
	}
	if m := check(in.URL); m != "" {
		return "url", m
	}
	if in.Intermediary != nil {
		if m := check(in.Intermediary.TokenURL); m != "" {
			return "intermediary", "tokenUrl: " + m
		}
	}
	if in.CredentialKind == store.KindOAuth && in.OAuth != nil && in.OAuth.TokenURL != "" {
		if m := check(in.OAuth.TokenURL); m != "" {
			return "oauth", "tokenUrl: " + m
		}
	}
	return "", ""
}

func invalidField(w http.ResponseWriter, field, msg string) {
	writeErr(w, http.StatusUnprocessableEntity, "invalid_"+field, field+": "+msg)
}
