package oauth

import (
	"net/url"
	"strings"
	"testing"
)

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// The WWW-Authenticate header of a 401 comes from the server being added and
// names the metadata the hub fetches next. A quoted value must come back as
// it was written, and a parameter must not take the value of another one.
func FuzzParseChallenge(f *testing.F) {
	f.Add(`Bearer realm="mcp", resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource"`,
		"https://mcp.example.test/.well-known/oauth-protected-resource/mcp", "read write")
	f.Add(`Bearer error="invalid_token", error_description="The access token expired"`, `https://a.test/x?y="z"`, `files:read`)
	f.Add(`Basic realm=hub`, `\`, ``)
	f.Add(`Bearer scope="a, resource_metadata=b"`, `", scope="evil`, `x\`)
	f.Fuzz(func(t *testing.T, header, metadata, scope string) {
		for name := range parseChallenge(header) {
			if name == "" || name != strings.ToLower(name) || strings.ContainsAny(name, " \t") {
				t.Fatalf("parseChallenge(%q) has the name %q", header, name)
			}
		}
		h := `Bearer error="invalid_token", Resource_Metadata=` + quote(metadata) + `, scope=` + quote(scope)
		got := parseChallenge(h)
		if got["resource_metadata"] != metadata || got["scope"] != scope || got["error"] != "invalid_token" {
			t.Fatalf("parseChallenge(%q) = %q, want resource_metadata %q and scope %q", h, got, metadata, scope)
		}
	})
}

// The protected resource metadata must describe the server it was fetched
// for; metadata of another host is refused.
func FuzzSameResource(f *testing.F) {
	f.Add("https://mcp.example.test/mcp", "https://MCP.example.test/mcp/")
	f.Add("https://mcp.example.test", "https://mcp.example.test.evil.test")
	f.Add("https://mcp.example.test:8443/a?b=c", "https://mcp.example.test/a?b=c")
	f.Add("https://user@mcp.example.test/", "https://mcp.example.test/")
	f.Fuzz(func(t *testing.T, a, b string) {
		if sameResource(a, b) != sameResource(b, a) {
			t.Fatalf("sameResource(%q, %q) is not symmetric", a, b)
		}
		ua, errA := url.Parse(a)
		ub, errB := url.Parse(b)
		if errA != nil || errB != nil {
			if sameResource(a, b) {
				t.Fatalf("sameResource(%q, %q) is true for a URL that does not parse", a, b)
			}
			return
		}
		if !sameResource(a, a) {
			t.Fatalf("sameResource(%q, %q) is false", a, a)
		}
		if sameResource(a, b) && (!strings.EqualFold(ua.Host, ub.Host) || !strings.EqualFold(ua.Scheme, ub.Scheme)) {
			t.Fatalf("sameResource(%q, %q) is true for another origin", a, b)
		}
	})
}
