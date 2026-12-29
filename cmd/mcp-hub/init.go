package main

import (
	"log/slog"
	"os"

	"github.com/aiwcorpo/mcp-hub/internal/bootstrap"
	"github.com/aiwcorpo/mcp-hub/internal/config"
)

func initSecrets() error {
	cfg, err := config.LoadInit(os.Getenv)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	return bootstrap.Run(cfg, logger)
}
