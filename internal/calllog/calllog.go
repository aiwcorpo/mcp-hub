// Package calllog records tool calls and administrator changes in Postgres and
// as one JSON line each on stdout, and enforces the retention period.
package calllog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

const (
	writeTimeout  = 5 * time.Second
	purgeInterval = time.Hour
)

// Recorder writes the logs. The logger is the process logger, so the stdout
// lines share its JSON format and carry msg "call" or "admin".
type Recorder struct {
	Store store.Store
	Log   *slog.Logger
}

// Call stores one tool call. A failure to store is logged and never reaches
// the caller: a call that already happened must not turn into an error.
func (r *Recorder) Call(ctx context.Context, c store.Call) {
	if c.At.IsZero() {
		c.At = time.Now()
	}
	r.Log.Info("call",
		"user_sub", c.UserSub, "user", c.UserName, "server", c.ServerID, "tool", c.Tool, "class", c.Class,
		"status", c.Status, "duration_ms", c.DurationMS, "request_id", c.RequestID, "args_sha256", c.ArgsSHA256)

	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	if err := r.Store.AppendCall(wctx, c); err != nil {
		r.Log.Error("cannot store call log entry", "err", err, "request_id", c.RequestID)
	}
}

// Admin puts an administrator change on stdout. The database row is written by
// the store in the transaction of the change itself.
func (r *Recorder) Admin(e store.AdminEntry) {
	r.Log.Info("admin", "actor_sub", e.ActorSub, "actor", e.ActorName, "action", e.Action,
		"target_type", e.TargetType, "target", e.TargetID, "detail", e.Detail)
}

// ArgsHash is the SHA-256 of the raw JSON arguments of a call, so that the log
// can show whether two calls had the same input without keeping the input.
func ArgsHash(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// RunRetention deletes log entries older than the retention period, and
// expired sessions, until ctx ends.
func (r *Recorder) RunRetention(ctx context.Context, retentionDays int) {
	run := func() {
		cutoff := time.Now().AddDate(0, 0, -retentionDays)
		n, err := r.Store.PurgeLogs(ctx, cutoff)
		if err != nil {
			r.Log.Error("log retention failed", "err", err)
		} else if n > 0 {
			r.Log.Info("log retention", "deleted", n, "older_than", cutoff.Format(time.RFC3339))
		}
		if _, err := r.Store.PurgeSessions(ctx, time.Now()); err != nil {
			r.Log.Error("session cleanup failed", "err", err)
		}
	}
	run()
	t := time.NewTicker(purgeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}
