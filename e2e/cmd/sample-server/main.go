// Command sample-server runs the sample MCP server for the development stack.
package main

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/aiwcorpo/mcp-hub/e2e/sample"
)

func main() {
	addr := os.Getenv("SAMPLE_LISTEN")
	if addr == "" {
		addr = ":8080"
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", requireToken(os.Getenv("SAMPLE_REQUIRE_TOKEN"), os.Getenv("SAMPLE_TOKEN_HEADER"), sample.Handler()))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	slog.Info("sample server listening", "addr", addr)
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("sample server stopped", "err", err)
		os.Exit(1)
	}
}

// requireToken answers 401 unless the request carries the bearer token that the
// development stack stores as the PAT of a test user. An empty token disables
// the check. With header set to anything but Authorization (X-MCP-Credential),
// the token is expected there without the Bearer prefix: behind a gateway that
// puts its own token into Authorization, the PAT of the user arrives only in
// that header.
func requireToken(token, header string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	want := []byte("Bearer " + token)
	if header == "" || http.CanonicalHeaderKey(header) == "Authorization" {
		header = "Authorization"
	} else {
		want = []byte(token)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get(header)), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
