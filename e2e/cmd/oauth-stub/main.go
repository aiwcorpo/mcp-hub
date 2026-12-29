// Command oauth-stub runs the OAuth stub for the development stack: an
// authorization server and the sample MCP server behind it at /mcp.
package main

import (
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/aiwcorpo/mcp-hub/e2e/oauthstub"
)

func main() {
	if os.Getenv("STUB_CLIENT_ID") == "" || os.Getenv("STUB_REDIRECT_URI") == "" {
		slog.Error("STUB_CLIENT_ID and STUB_REDIRECT_URI are required, STUB_CLIENT_SECRET is optional")
		os.Exit(1)
	}
	expires, _ := strconv.Atoi(os.Getenv("STUB_EXPIRES_IN"))
	addr := os.Getenv("STUB_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	stub := oauthstub.New(oauthstub.Config{
		ClientID: os.Getenv("STUB_CLIENT_ID"), ClientSecret: os.Getenv("STUB_CLIENT_SECRET"),
		RedirectURI: os.Getenv("STUB_REDIRECT_URI"), ExpiresIn: expires, Scope: os.Getenv("STUB_SCOPE"),
	})
	srv := &http.Server{Addr: addr, Handler: stub, ReadHeaderTimeout: 10 * time.Second}
	slog.Info("oauth stub listening", "addr", addr)
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("oauth stub stopped", "err", err)
		os.Exit(1)
	}
}
