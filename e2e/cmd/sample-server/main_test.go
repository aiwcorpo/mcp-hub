package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequireToken(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	cases := []struct {
		name, token, header string
		set                 map[string]string
		want                int
	}{
		{"no check", "", "", nil, http.StatusNoContent},
		{"bearer", "pat", "", map[string]string{"Authorization": "Bearer pat"}, http.StatusNoContent},
		{"authorization named explicitly", "pat", "authorization", map[string]string{"Authorization": "Bearer pat"}, http.StatusNoContent},
		{"authorization named explicitly without prefix", "pat", "Authorization", map[string]string{"Authorization": "pat"}, http.StatusUnauthorized},
		{"bearer missing", "pat", "", nil, http.StatusUnauthorized},
		{"bearer in the other header", "pat", "", map[string]string{"X-MCP-Credential": "pat"}, http.StatusUnauthorized},
		{"credential header", "pat", "X-MCP-Credential", map[string]string{"Authorization": "Bearer gateway", "X-MCP-Credential": "pat"}, http.StatusNoContent},
		{"credential header with bearer prefix", "pat", "X-MCP-Credential", map[string]string{"X-MCP-Credential": "Bearer pat"}, http.StatusUnauthorized},
		{"credential only in authorization", "pat", "X-MCP-Credential", map[string]string{"Authorization": "Bearer pat"}, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			for k, v := range tc.set {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			requireToken(tc.token, tc.header, ok).ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
		})
	}
}
