// Command intermediary-stub runs the intermediary stub for the development stack.
package main

import (
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/aiwcorpo/mcp-hub/e2e/intermediary"
)

func main() {
	backend, err := url.Parse(os.Getenv("STUB_BACKEND"))
	if err != nil || backend.Host == "" {
		slog.Error("STUB_BACKEND must be the URL of the MCP endpoint behind the stub")
		os.Exit(1)
	}
	if os.Getenv("STUB_CLIENT_ID") == "" || os.Getenv("STUB_CLIENT_SECRET") == "" {
		slog.Error("STUB_CLIENT_ID and STUB_CLIENT_SECRET are required")
		os.Exit(1)
	}
	addr := os.Getenv("STUB_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	stub := intermediary.New(intermediary.Config{
		ClientID: os.Getenv("STUB_CLIENT_ID"), ClientSecret: os.Getenv("STUB_CLIENT_SECRET"), Backend: backend,
	})
	srv := &http.Server{Addr: addr, Handler: stub, ReadHeaderTimeout: 10 * time.Second}
	slog.Info("intermediary stub listening", "addr", addr, "backend", backend.String())
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("intermediary stub stopped", "err", err)
		os.Exit(1)
	}
}
