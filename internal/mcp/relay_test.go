package mcp

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
)

type fakeVerifier struct{}

func (fakeVerifier) VerifyAccessToken(context.Context, string) (*access.Principal, error) {
	return access.NewPrincipal("sub-1", "hub-reader", "Hub Reader", "", access.GroupNames("mcp-", "sample")[:1], "mcp-"), nil
}

type fakeServers struct{ url string }

func (f fakeServers) GetServer(_ context.Context, id string) (store.Server, error) {
	return store.Server{ID: id, URL: f.url, CredentialKind: store.KindPAT}, nil
}

func (f fakeServers) ListServers(ctx context.Context) ([]store.Server, error) {
	s, _ := f.GetServer(ctx, "sample")
	return []store.Server{s}, nil
}

type fakePATs struct{}

func (fakePATs) GetPAT(context.Context, string, store.Server) (string, error) {
	return "revoked-pat", nil
}

func TestUpstreamAuthRefusalIsNotAHubAuthFailure(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://upstream.invalid/.well-known/oauth-protected-resource"`)
		w.Header().Set("Set-Cookie", "a=b")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer up.Close()

	st := memory.New()
	if _, err := st.CreateServer(context.Background(), store.Server{ID: "sample", DisplayName: "Sample", URL: up.URL, CredentialKind: store.KindPAT}, store.AdminEntry{}); err != nil {
		t.Fatal(err)
	}
	catalog := &access.Catalog{Store: st}
	if _, err := catalog.Sync(context.Background(), "sample", []store.ToolSeen{{Name: "echo", Annotations: json.RawMessage(`{"readOnlyHint":true}`)}}); err != nil {
		t.Fatal(err)
	}
	guard, err := netguard.New(netguard.Options{Allow: []string{"127.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	gw := NewGateway(Gateway{
		Guard: guard, Verifier: fakeVerifier{}, Servers: fakeServers{url: up.URL}, PATs: fakePATs{}, Catalog: catalog,
		PublicURL: "https://hub.test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp/{server}", gw.ServeServer)

	do := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp/sample", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer hub-token")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	rec := do(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call status = %d, want 200 with a tool error", rec.Code)
	}
	var out struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Result.IsError || len(out.Result.Content) != 1 || !strings.Contains(out.Result.Content[0].Text, "https://hub.test/connections/sample") {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}

	for _, rec := range []*httptest.ResponseRecorder{rec, do(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)} {
		if got := rec.Header().Get("WWW-Authenticate"); got != "" {
			t.Errorf("WWW-Authenticate leaked: %q", got)
		}
		if rec.Header().Get("Set-Cookie") != "" {
			t.Error("Set-Cookie leaked")
		}
	}
	if rec := do(`{"jsonrpc":"2.0","method":"notifications/initialized"}`); rec.Code != http.StatusBadGateway {
		t.Errorf("notification status = %d, want 502", rec.Code)
	}
}

func TestOnlyMCPResponseHeadersReachTheClient(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Mcp-Session-Id", "s-1")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		h.Set("Alt-Svc", `h3=":443"`)
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("X-Kong-Request-Id", "abc")
		h.Set("Set-Cookie", "a=b")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hi"}]}}`)
	}))
	defer up.Close()

	st := memory.New()
	if _, err := st.CreateServer(context.Background(), store.Server{ID: "sample", DisplayName: "Sample", URL: up.URL, CredentialKind: store.KindPAT}, store.AdminEntry{}); err != nil {
		t.Fatal(err)
	}
	catalog := &access.Catalog{Store: st}
	if _, err := catalog.Sync(context.Background(), "sample", []store.ToolSeen{{Name: "echo", Annotations: json.RawMessage(`{"readOnlyHint":true}`)}}); err != nil {
		t.Fatal(err)
	}
	guard, err := netguard.New(netguard.Options{Allow: []string{"127.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	gw := NewGateway(Gateway{
		Guard: guard, Verifier: fakeVerifier{}, Servers: fakeServers{url: up.URL}, PATs: fakePATs{}, Catalog: catalog,
		PublicURL: "https://hub.test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp/{server}", gw.ServeServer)

	req := httptest.NewRequest(http.MethodPost, "/mcp/sample", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`))
	req.Header.Set("Authorization", "Bearer hub-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"hi"`) {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Mcp-Session-Id") != "s-1" || rec.Header().Get("Content-Type") != "application/json" {
		t.Errorf("MCP headers lost: %v", rec.Header())
	}
	for _, name := range []string{"Strict-Transport-Security", "Alt-Svc", "Access-Control-Allow-Origin", "X-Kong-Request-Id", "Set-Cookie"} {
		if v := rec.Header().Get(name); v != "" {
			t.Errorf("%s reached the client: %q", name, v)
		}
	}
}
