package mcp

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aiwcorpo/mcp-hub/e2e/sample"
	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
)

type twoServerVerifier struct{}

func (twoServerVerifier) VerifyAccessToken(context.Context, string) (*access.Principal, error) {
	return access.NewPrincipal("sub-1", "hub-reader", "", "", []string{"mcp-healthy-read", "mcp-hung-read"}, "mcp-"), nil
}

func TestAggregatedListLeavesOutAServerThatDoesNotAnswer(t *testing.T) {
	healthy := httptest.NewServer(sample.Handler())
	defer healthy.Close()
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-release
	}))
	defer hung.Close()
	defer close(release)

	st := memory.New()
	for id, url := range map[string]string{"healthy": healthy.URL, "hung": hung.URL} {
		if _, err := st.CreateServer(context.Background(), store.Server{ID: id, DisplayName: id, URL: url, CredentialKind: store.KindNone}, store.AdminEntry{}); err != nil {
			t.Fatal(err)
		}
	}
	guard, err := netguard.New(netguard.Options{Allow: []string{"127.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	gw := NewGateway(Gateway{
		Guard: guard, Verifier: twoServerVerifier{}, Servers: st, PATs: fakePATs{}, Catalog: &access.Catalog{Store: st},
		PublicURL: "https://hub.test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), listTimeout: time.Second,
	})

	// The deadline of the client is well above the limit for one server.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer hub-token")
	rec := httptest.NewRecorder()
	gw.ServeAggregated(rec, req)
	if ctx.Err() != nil {
		t.Fatal("the hung server held the list until the client gave up")
	}
	if body := rec.Body.String(); !strings.Contains(body, `"healthy__greet"`) || strings.Contains(body, "hung__") {
		t.Fatalf("list = %s, want the tools of the healthy server only", body)
	}
}
