package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/calllog"
	"github.com/aiwcorpo/mcp-hub/internal/config"
	"github.com/aiwcorpo/mcp-hub/internal/login"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/vault"
	"github.com/aiwcorpo/mcp-hub/internal/web"
)

// Kept below the 30 s stop_grace_period of the app service in compose.yaml.
const shutdownTimeout = 20 * time.Second

// How long startup waits for Postgres and OpenBao, which compose starts in
// parallel with the app on a cold machine.
const dependencyTimeout = 2 * time.Minute

func serve() error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	if cfg.TLSCert == "" {
		return errors.New("MCP_HUB_TLS_CERT and MCP_HUB_TLS_KEY are required, run the init command to generate a certificate")
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return fmt.Errorf("load TLS key pair: %w", err)
	}
	roots, err := cfg.RootCAs()
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dsn, err := cfg.DatabaseDSN()
	if err != nil {
		return err
	}
	st, err := openStore(ctx, dsn, logger)
	if err != nil {
		return err
	}
	defer st.Close()

	bao, err := vault.New(vault.Config{
		Addr: cfg.Bao.Addr, RoleIDFile: cfg.Bao.RoleIDFile, SecretIDFile: cfg.Bao.SecretIDFile, Mount: cfg.Bao.Mount, Logger: logger,
	})
	if err != nil {
		return err
	}
	connectCtx, cancelConnect := context.WithTimeout(ctx, dependencyTimeout)
	lease, err := bao.Connect(connectCtx)
	cancelConnect()
	if err != nil {
		return fmt.Errorf("connect to OpenBao: %w", err)
	}
	backgroundCtx, cancelBackground := context.WithCancel(context.Background())
	defer cancelBackground()
	go bao.Renew(backgroundCtx, lease)

	idp := access.NewIdP(cfg.OIDC, cfg.PublicURL)
	if idp != nil && roots != nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		idp.HTTP = &http.Client{Transport: transport}
	}
	if idp == nil {
		logger.Warn("no identity provider configured: only the bootstrap admin can sign in and /mcp refuses every request")
		if err := login.EnsureBootstrapAdmin(ctx, st, cfg.BootstrapPasswordFile, logger); err != nil {
			return fmt.Errorf("bootstrap admin: %w", err)
		}
	}

	recorder := &calllog.Recorder{Store: st, Log: logger}
	go recorder.RunRetention(backgroundCtx, cfg.LogRetentionDays)

	guard, err := netguard.New(netguard.Options{Allow: cfg.UpstreamAllow, RootCAs: roots})
	if err != nil {
		return err
	}
	app := web.New(web.Deps{Config: cfg, Guard: guard, Logger: logger, Store: st, Vault: bao, IdP: idp, Calls: recorder, Version: version, Ready: []func(context.Context) error{bao.Ready}})
	baseCtx, cancelStreams := context.WithCancel(context.Background())
	defer cancelStreams()
	srv := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
		Addr:              cfg.Listen,
		Handler:           app,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	failed := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.Listen, "version", version)
		failed <- srv.ListenAndServeTLS("", "")
	}()

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	app.SetDraining()
	cancelStreams()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	return nil
}

func openStore(ctx context.Context, dsn string, logger *slog.Logger) (store.Store, error) {
	ctx, cancel := context.WithTimeout(ctx, dependencyTimeout)
	defer cancel()
	delay := time.Second
	for {
		st, err := store.Open(ctx, dsn)
		if err == nil {
			return st, nil
		}
		logger.Warn("postgres not ready, retrying", "err", err, "retry_in", delay)
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("open store: %w (last error: %v)", ctx.Err(), err)
		case <-time.After(delay):
		}
		if delay < 8*time.Second {
			delay *= 2
		}
	}
}
