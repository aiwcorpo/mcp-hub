package calllog

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
)

func TestCallGoesToStoreAndStdout(t *testing.T) {
	var buf bytes.Buffer
	st := memory.New()
	r := &Recorder{Store: st, Log: slog.New(slog.NewJSONHandler(&buf, nil))}

	r.Call(context.Background(), store.Call{UserSub: "u", UserName: "hub-reader", ServerID: "sample", Tool: "greet", Status: "ok", DurationMS: 12, RequestID: "r1", ArgsSHA256: ArgsHash([]byte(`{"a":1}`))})

	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("stdout line is not JSON: %v: %s", err, buf.String())
	}
	if line["msg"] != "call" || line["tool"] != "greet" || line["server"] != "sample" {
		t.Fatalf("line = %v", line)
	}
	got, _ := st.ListCalls(context.Background(), store.CallFilter{})
	if len(got) != 1 || got[0].Tool != "greet" || len(got[0].ArgsSHA256) != 64 {
		t.Fatalf("stored = %+v", got)
	}
}

func TestArgsHash(t *testing.T) {
	if ArgsHash(nil) != "" {
		t.Error("empty arguments must give an empty hash")
	}
	if ArgsHash([]byte("x")) != "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881" {
		t.Error("unexpected SHA-256")
	}
}

func TestRetentionDeletesOldEntries(t *testing.T) {
	st := memory.New()
	ctx, cancel := context.WithCancel(context.Background())
	_ = st.AppendCall(ctx, store.Call{At: time.Now().AddDate(0, 0, -100), ServerID: "a", Tool: "t", Status: "ok"})
	_ = st.AppendCall(ctx, store.Call{ServerID: "a", Tool: "t2", Status: "ok"})
	done := make(chan struct{})
	r := &Recorder{Store: st, Log: slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))}
	go func() { r.RunRetention(ctx, 90); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got, _ := st.ListCalls(ctx, store.CallFilter{}); len(got) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if got, _ := st.ListCalls(context.Background(), store.CallFilter{}); len(got) != 1 || got[0].Tool != "t2" {
		t.Fatalf("after retention: %+v", got)
	}
}
