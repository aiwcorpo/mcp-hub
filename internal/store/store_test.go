package store_test

import (
	"context"
	"os"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
	"github.com/aiwcorpo/mcp-hub/internal/store/storetest"
)

func TestMemoryContract(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return memory.New() })
}

func TestPostgresContract(t *testing.T) {
	dsn := os.Getenv("MCP_HUB_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("MCP_HUB_TEST_DATABASE_URL is not set")
	}
	storetest.Run(t, func(t *testing.T) store.Store {
		ctx := context.Background()
		pg, err := store.Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pg.Close)
		if err := pg.TruncateAll(ctx); err != nil {
			t.Fatal(err)
		}
		return pg
	})
}
