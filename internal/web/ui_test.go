package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func portalFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":       {Data: []byte("<!doctype html><title>mcp-hub</title>")},
		"main-ABCD1234.js": {Data: []byte("console.log(1)")},
		"favicon.png":      {Data: []byte("png")},
	}
}

func get(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestPortalServesIndexForDeepLinks(t *testing.T) {
	h := portalHandler(portalFS())
	for _, target := range []string{"/", "/servers", "/servers/sample/edit", "/connections/sample?oauth=connected"} {
		rec := get(t, h, http.MethodGet, target)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>mcp-hub</title>") {
			t.Errorf("%s: status %d body %q", target, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'none'") {
			t.Errorf("%s: CSP %q", target, got)
		}
		if rec.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: index.html must not be cached, got %q", target, rec.Header().Get("Cache-Control"))
		}
	}
}

func TestPortalServesFilesWithCacheRules(t *testing.T) {
	h := portalHandler(portalFS())
	js := get(t, h, http.MethodGet, "/main-ABCD1234.js")
	if js.Code != http.StatusOK || !strings.Contains(js.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("script: status %d cache %q", js.Code, js.Header().Get("Cache-Control"))
	}
	png := get(t, h, http.MethodGet, "/favicon.png")
	if png.Code != http.StatusOK || png.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("favicon: status %d cache %q", png.Code, png.Header().Get("Cache-Control"))
	}
}

func TestPortalDoesNotAnswerForMissingFilesOrHubPaths(t *testing.T) {
	h := portalHandler(portalFS())
	for _, target := range []string{"/missing.js", "/api/v1/nothing", "/mcp/a/b", "/auth/unknown", "/oauth/x", "/.well-known/other"} {
		rec := get(t, h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "<title>") {
			t.Errorf("%s: status %d body %q", target, rec.Code, rec.Body.String())
		}
	}
}

func TestPortalWithoutBuildExplainsItself(t *testing.T) {
	h := portalHandler(fstest.MapFS{})
	rec := get(t, h, http.MethodGet, "/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "npm run build") {
		t.Errorf("status %d body %q", rec.Code, rec.Body.String())
	}
	if rec := get(t, h, http.MethodGet, "/servers"); rec.Code != http.StatusNotFound {
		t.Errorf("/servers without a build: status %d", rec.Code)
	}
}

func TestPortalIgnoresPathTraversal(t *testing.T) {
	rec := get(t, portalHandler(portalFS()), http.MethodGet, "/../main-ABCD1234.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
}
