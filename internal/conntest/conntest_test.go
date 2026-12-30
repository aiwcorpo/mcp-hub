package conntest_test

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/conntest"
	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/intermediary"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
	"github.com/aiwcorpo/mcp-hub/internal/store"
)

type noTokens struct{}

func (noTokens) Fresh(context.Context, store.Server) (intermediary.Token, error) {
	return intermediary.Token{}, intermediary.ErrNotConfigured
}

type noPATs struct{}

func (noPATs) GetPAT(context.Context, string, store.Server) (string, error) { return "", nil }

func tester(t *testing.T, o netguard.Options) *conntest.Tester {
	t.Helper()
	g, err := netguard.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return &conntest.Tester{Guard: g, Intermediary: noTokens{}, PATs: noPATs{}}
}

func statuses(r conntest.Result) string {
	var parts []string
	for _, s := range r.Steps {
		parts = append(parts, s.Name+"="+s.Status)
	}
	return strings.Join(parts, " ")
}

func TestUntrustedCertificateFailsAtTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	tt := tester(t, netguard.Options{Allow: []string{"127.0.0.0/8"}})
	res := tt.Run(context.Background(), store.Server{ID: "x", URL: srv.URL + "/mcp", CredentialKind: store.KindNone}, "u")
	if res.OK || statuses(res) != "dns=ok tls=failed intermediary_token=skipped initialize=skipped tools_list=skipped" {
		t.Fatalf("steps: %s", statuses(res))
	}
	if !strings.HasPrefix(res.Failure, "tls: ") || !strings.Contains(res.Failure, "does not trust") {
		t.Errorf("failure = %q", res.Failure)
	}
}

func TestExtraRootPassesTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	tt := tester(t, netguard.Options{Allow: []string{"127.0.0.0/8"}, RootCAs: roots})
	res := tt.Run(context.Background(), store.Server{ID: "x", URL: srv.URL + "/mcp", CredentialKind: store.KindNone}, "u")
	if !strings.HasPrefix(statuses(res), "dns=ok tls=ok intermediary_token=skipped initialize=failed") {
		t.Fatalf("steps: %s, failure %q", statuses(res), res.Failure)
	}
}

func TestNameThatDoesNotResolve(t *testing.T) {
	tt := tester(t, netguard.Options{Resolve: func(context.Context, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "gone.test", IsNotFound: true}
	}})
	res := tt.Run(context.Background(), store.Server{ID: "x", URL: "https://gone.test/mcp", CredentialKind: store.KindNone}, "u")
	if res.OK || !strings.HasPrefix(res.Failure, "dns: the name gone.test does not exist") || statuses(res) != "dns=failed tls=skipped intermediary_token=skipped initialize=skipped tools_list=skipped" {
		t.Errorf("%q %s", res.Failure, statuses(res))
	}
}

func TestClosedPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	tt := tester(t, netguard.Options{Allow: []string{"127.0.0.0/8"}})
	res := tt.Run(context.Background(), store.Server{ID: "x", URL: "http://" + addr + "/mcp", CredentialKind: store.KindNone}, "u")
	if res.OK || !strings.HasPrefix(res.Failure, "initialize: the connection was refused") {
		t.Errorf("failure = %q", res.Failure)
	}
}

func TestMetadataAddressIsNotAllowable(t *testing.T) {
	tt := tester(t, netguard.Options{Allow: []string{"169.254.0.0/16"}})
	res := tt.Run(context.Background(), store.Server{ID: "x", URL: "http://169.254.169.254/mcp", CredentialKind: store.KindNone}, "u")
	if res.OK || !strings.Contains(res.Failure, "metadata") || strings.Contains(res.Failure, "MCP_HUB_UPSTREAM_ALLOW") {
		t.Errorf("failure = %q", res.Failure)
	}
}

type notConnected struct{}

func (notConnected) AccessToken(context.Context, store.Server, string) (string, error) {
	return "", credentials.ErrNotConnected
}

func TestOAuthServerAsksTheAdministratorToConnect(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	tt := tester(t, netguard.Options{Allow: []string{"127.0.0.0/8"}})
	tt.OAuth = notConnected{}
	res := tt.Run(context.Background(), store.Server{ID: "x", URL: srv.URL + "/mcp", CredentialKind: store.KindOAuth}, "u")
	if res.OK || !strings.HasPrefix(res.Failure, "initialize: you have not connected your account") {
		t.Errorf("failure = %q", res.Failure)
	}
}
