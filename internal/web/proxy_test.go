package web_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/config"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
	"github.com/aiwcorpo/mcp-hub/internal/vault"
	"github.com/aiwcorpo/mcp-hub/internal/web"
)

func TestIdPProxyForwardsOnlyThePublicPaths(t *testing.T) {
	var gotPath, gotProto string
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotProto = r.URL.Path, r.Header.Get("X-Forwarded-Proto")
		_, _ = w.Write([]byte("keycloak"))
	}))
	defer kc.Close()
	target, _ := url.Parse(kc.URL)

	app := web.New(web.Deps{
		Config: &config.Config{PublicURL: "https://hub.test", IdPProxyURL: target},
		Logger: quiet, Store: memory.New(), Vault: vault.NewMemory(),
	})
	srv := httptest.NewServer(app)
	defer srv.Close()

	get := func(path string) (int, string) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/auth/realms/mcp-hub/protocol/openid-connect/auth"); code != 200 || body != "keycloak" || gotPath != "/auth/realms/mcp-hub/protocol/openid-connect/auth" || gotProto != "https" {
		t.Errorf("realm path: %d %q path=%q proto=%q", code, body, gotPath, gotProto)
	}
	for _, p := range []string{"/auth/admin/master/console/", "/auth/realms/master/", "/auth/ADMIN/x"} {
		if code, body := get(p); code != 404 || body == "keycloak" {
			t.Errorf("%s reached the identity provider: %d", p, code)
		}
	}
	gotPath = ""
	if code, _ := get("/auth/login"); code != 200 || gotPath != "" {
		t.Errorf("/auth/login must stay with the app, got %d and upstream path %q", code, gotPath)
	}
}

func TestReadyzReportsFailingDependency(t *testing.T) {
	app := web.New(web.Deps{
		Config: &config.Config{}, Logger: quiet, Store: memory.New(), Vault: vault.NewMemory(),
		Ready: []func(context.Context) error{func(context.Context) error { return errors.New("bao down") }},
	})
	srv := httptest.NewServer(app)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("readyz = %d", resp.StatusCode)
	}
}
