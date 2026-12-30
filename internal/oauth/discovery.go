// Package oauth lets users connect their own account on a system behind an
// MCP server: discovery of the authorization server, the authorization code
// flow with PKCE, and the lifecycle of the tokens (refresh before expiry and
// after a 401).
package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	maxMetadataBytes   = 64 << 10
	protectedWellKnown = "/.well-known/oauth-protected-resource"
	oauthWellKnown     = "/.well-known/oauth-authorization-server"
	oidcWellKnown      = "/.well-known/openid-configuration"
)

// Discovery is what the metadata of a server and its authorization server say.
type Discovery struct {
	// Resource is the identifier the protected resource metadata gives itself.
	Resource string `json:"resource"`
	// Issuer identifies the authorization server.
	Issuer           string `json:"issuer"`
	AuthorizationURL string `json:"authorizationUrl"`
	TokenURL         string `json:"tokenUrl"`
	// Scopes are the scopes the server asked for in its challenge, or else the
	// ones its metadata lists.
	Scopes []string `json:"scopes"`
	// RegistrationURL is set when the authorization server offers dynamic
	// client registration. The hub does not use it: the administrator
	// registers the client.
	RegistrationURL string `json:"registrationUrl"`
	// IssParameterSupported is authorization_response_iss_parameter_supported
	// of the authorization server metadata (RFC 9207).
	IssParameterSupported bool `json:"issParameterSupported"`
}

// DiscoveryError is a failure of discovery in words an administrator can act
// on. Step says which request failed.
type DiscoveryError struct {
	Step    string
	Message string
}

func (e *DiscoveryError) Error() string { return e.Step + ": " + e.Message }

func fail(step, format string, args ...any) error {
	return &DiscoveryError{Step: step, Message: fmt.Sprintf(format, args...)}
}

// Discoverer finds the OAuth endpoints of an MCP server from its 401 answer.
type Discoverer struct {
	// HTTP must dial through the outbound address policy.
	HTTP *http.Client
	// AllowPlainHTTP admits http metadata URLs, for development stacks.
	AllowPlainHTTP bool
	// Version goes to User-Agent.
	Version string
}

// Discover asks the server for an answer without credentials. A 401 carries
// the address of the protected resource metadata (RFC 9728), which names the
// authorization server, whose metadata (RFC 8414, or the OpenID Connect
// variant) holds the endpoints.
func (d *Discoverer) Discover(ctx context.Context, serverURL string) (Discovery, error) {
	su, err := url.Parse(serverURL)
	if err != nil || su.Host == "" || !d.schemeOK(su) {
		return Discovery{}, fail("server", "the server URL is not valid")
	}
	challenge, err := d.challenge(ctx, serverURL)
	if err != nil {
		return Discovery{}, err
	}

	prm, err := d.protectedResource(ctx, su, challenge.resourceMetadata)
	if err != nil {
		return Discovery{}, err
	}
	if len(prm.AuthorizationServers) == 0 {
		return Discovery{}, fail("protected_resource", "the metadata lists no authorization server")
	}
	issuer := prm.AuthorizationServers[0]
	as, err := d.authorizationServer(ctx, issuer)
	if err != nil {
		return Discovery{}, err
	}

	out := Discovery{
		Resource: prm.Resource, Issuer: as.Issuer, AuthorizationURL: as.AuthorizationEndpoint, TokenURL: as.TokenEndpoint,
		RegistrationURL: as.RegistrationEndpoint, IssParameterSupported: as.IssParameterSupported,
	}
	switch {
	case challenge.scope != "":
		out.Scopes = strings.Fields(challenge.scope)
	default:
		out.Scopes = prm.ScopesSupported
	}
	if out.Scopes == nil {
		out.Scopes = []string{}
	}
	return out, nil
}

func (d *Discoverer) schemeOK(u *url.URL) bool {
	return u.Scheme == "https" || (u.Scheme == "http" && d.AllowPlainHTTP)
}

type challenge struct {
	resourceMetadata string
	scope            string
}

// challenge sends an initialize request without credentials and reads the
// WWW-Authenticate header of the 401.
func (d *Discoverer) challenge(ctx context.Context, serverURL string) (challenge, error) {
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcp-hub","version":"` + d.version() + `"}}}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL, strings.NewReader(body))
	if err != nil {
		return challenge{}, fail("server", "the server URL is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", "mcp-hub")
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return challenge{}, &DiscoveryError{Step: "server", Message: "the server cannot be reached: " + err.Error()}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxMetadataBytes))
	if resp.StatusCode != http.StatusUnauthorized {
		return challenge{}, fail("server", "the server answered %d to a request without credentials, discovery needs a 401 with a WWW-Authenticate header", resp.StatusCode)
	}
	var c challenge
	for _, h := range resp.Header.Values("WWW-Authenticate") {
		params := parseChallenge(h)
		if c.resourceMetadata == "" {
			c.resourceMetadata = params["resource_metadata"]
		}
		if c.scope == "" {
			c.scope = params["scope"]
		}
	}
	return c, nil
}

func (d *Discoverer) version() string {
	if d.Version == "" {
		return "dev"
	}
	return d.Version
}

type protectedResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

// protectedResource reads RFC 9728 metadata from the address in the challenge
// or, when the server gave none, from the well-known locations of the URL.
func (d *Discoverer) protectedResource(ctx context.Context, su *url.URL, advertised string) (protectedResourceMetadata, error) {
	// RFC 9728 section 3.3: the resource in the metadata is the identifier the
	// location was built from, which for the host root is the origin.
	type candidate struct{ location, resource string }
	var candidates []candidate
	if advertised != "" {
		candidates = append(candidates, candidate{advertised, su.String()})
	} else {
		candidates = append(candidates, candidate{wellKnown(su, protectedWellKnown), su.String()})
		if p := strings.Trim(su.Path, "/"); p != "" {
			root := *su
			root.Path, root.RawPath, root.RawQuery = "", "", ""
			candidates = append(candidates, candidate{wellKnown(&root, protectedWellKnown), root.String()})
		}
	}
	var lastErr error
	for _, cand := range candidates {
		c := cand.location
		cu, err := url.Parse(c)
		if err != nil || cu.Host == "" || !d.schemeOK(cu) {
			lastErr = fail("protected_resource", "the metadata address %q is not a valid URL", c)
			continue
		}
		var m protectedResourceMetadata
		if err := d.getJSON(ctx, "protected_resource", c, &m); err != nil {
			lastErr = err
			continue
		}
		if !sameResource(m.Resource, cand.resource) {
			return m, fail("protected_resource", "the metadata describes %q, not this server; refusing metadata of another resource", m.Resource)
		}
		return m, nil
	}
	if advertised == "" {
		return protectedResourceMetadata{}, fail("protected_resource", "the 401 had no resource_metadata and the well-known locations hold no metadata (%v)", lastErr)
	}
	return protectedResourceMetadata{}, lastErr
}

// sameResource compares resource identifiers the way RFC 9728 requires,
// ignoring only a trailing slash and the case of scheme and host.
func sameResource(got, want string) bool {
	g, errG := url.Parse(got)
	w, errW := url.Parse(want)
	if errG != nil || errW != nil {
		return false
	}
	return strings.EqualFold(g.Scheme, w.Scheme) && strings.EqualFold(g.Host, w.Host) &&
		strings.TrimRight(g.EscapedPath(), "/") == strings.TrimRight(w.EscapedPath(), "/") && g.RawQuery == w.RawQuery
}

type authorizationServerMetadata struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	RegistrationEndpoint          string   `json:"registration_endpoint"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	IssParameterSupported         bool     `json:"authorization_response_iss_parameter_supported"`
}

// authorizationServer reads RFC 8414 metadata for an issuer, with the OpenID
// Connect discovery document as the fallback that most identity providers
// answer.
func (d *Discoverer) authorizationServer(ctx context.Context, issuer string) (authorizationServerMetadata, error) {
	iu, err := url.Parse(issuer)
	if err != nil || iu.Host == "" || iu.RawQuery != "" || iu.Fragment != "" || !d.schemeOK(iu) {
		return authorizationServerMetadata{}, fail("authorization_server", "the issuer %q is not a valid URL", issuer)
	}
	candidates := []string{wellKnown(iu, oauthWellKnown), wellKnown(iu, oidcWellKnown), strings.TrimRight(issuer, "/") + oidcWellKnown}
	candidates = slices.Compact(candidates)
	var lastErr error
	for _, c := range candidates {
		var m authorizationServerMetadata
		if err := d.getJSON(ctx, "authorization_server", c, &m); err != nil {
			lastErr = err
			continue
		}
		if strings.TrimRight(m.Issuer, "/") != strings.TrimRight(issuer, "/") {
			return m, fail("authorization_server", "the metadata names the issuer %q instead of %q", m.Issuer, issuer)
		}
		return m, d.checkEndpoints(m)
	}
	return authorizationServerMetadata{}, fmt.Errorf("%w (tried %s)", lastErr, strings.Join(candidates, ", "))
}

func (d *Discoverer) checkEndpoints(m authorizationServerMetadata) error {
	for name, raw := range map[string]string{"authorization_endpoint": m.AuthorizationEndpoint, "token_endpoint": m.TokenEndpoint} {
		u, err := url.Parse(raw)
		if raw == "" || err != nil || u.Host == "" || u.Fragment != "" || !d.schemeOK(u) {
			return fail("authorization_server", "%s is missing or not a usable URL", name)
		}
	}
	if len(m.CodeChallengeMethodsSupported) > 0 && !slices.Contains(m.CodeChallengeMethodsSupported, "S256") {
		return fail("authorization_server", "the authorization server does not support PKCE with S256")
	}
	return nil
}

// wellKnown builds the RFC 8414 / RFC 9728 location: the well-known segment
// goes between the host and the path of the identifier.
func wellKnown(u *url.URL, segment string) string {
	out := url.URL{Scheme: u.Scheme, Host: u.Host, Path: segment + "/" + strings.Trim(u.Path, "/")}
	out.Path = strings.TrimRight(out.Path, "/")
	return out.String()
}

func (d *Discoverer) getJSON(ctx context.Context, step, rawURL string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fail(step, "%q is not a valid URL", rawURL)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mcp-hub")
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return fail(step, "%s cannot be reached: %v", rawURL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil {
		return fail(step, "%s: reading the answer failed: %v", rawURL, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fail(step, "%s answered %d", rawURL, resp.StatusCode)
	}
	if len(raw) > maxMetadataBytes {
		return fail(step, "%s answered more than 64 KiB", rawURL)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(into); err != nil {
		return fail(step, "%s did not answer JSON metadata", rawURL)
	}
	return nil
}

// parseChallenge reads the auth-params of a WWW-Authenticate value. Names are
// lower-cased; values may be tokens or quoted strings. Anything it cannot
// read is skipped, because a malformed header must not stop discovery from
// falling back to the well-known locations.
func parseChallenge(h string) map[string]string {
	out := map[string]string{}
	s := strings.TrimSpace(h)
	if _, rest, ok := strings.Cut(s, " "); ok {
		s = rest
	} else {
		return out
	}
	for len(s) > 0 {
		s = strings.TrimLeft(s, " ,\t")
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			break
		}
		name := strings.ToLower(strings.TrimSpace(s[:eq]))
		if name == "" {
			break
		}
		s = strings.TrimLeft(s[eq+1:], " \t")
		var val string
		if strings.HasPrefix(s, `"`) {
			var b strings.Builder
			i := 1
			for ; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
			}
			val = b.String()
			if i < len(s) {
				i++
			}
			s = s[i:]
		} else {
			end := strings.IndexAny(s, ", \t")
			if end < 0 {
				end = len(s)
			}
			val, s = s[:end], s[end:]
		}
		if _, dup := out[name]; !dup && !strings.ContainsAny(name, " \t") {
			out[name] = val
		}
	}
	return out
}
