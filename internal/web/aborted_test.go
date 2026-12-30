package web_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

const greetCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"greet","arguments":{}}}`

// startCall sends a tools/call that the test can cancel.
func startCall(ctx context.Context, h *hub, token string) (*http.Response, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, h.srv.URL+"/mcp/sample", strings.NewReader(greetCall))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	return http.DefaultClient.Do(req)
}

func wantOneCall(t *testing.T, h *hub, status string) {
	t.Helper()
	var calls []store.Call
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var err error
		if calls, err = h.st.ListCalls(context.Background(), store.CallFilter{}); err != nil {
			t.Fatal(err)
		}
		if len(calls) > 0 {
			break
		}
	}
	if len(calls) != 1 || calls[0].Status != status || calls[0].Tool != "greet" {
		t.Fatalf("call log = %+v, want one greet call with status %q", calls, status)
	}
}

func startEvents(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n")
	_ = http.NewResponseController(w).Flush()
}

func TestCallIsLoggedWhenTheClientLeavesMidStream(t *testing.T) {
	h := newHub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		startEvents(w)
		<-r.Context().Done()
	}), true)
	h.seedSampleTools(t)
	reader := h.token(t, "hub-reader", "mcp-sample-read")
	h.putPAT(t, reader, "pat-1")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resp, err := startCall(ctx, h, reader)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	cancel()
	wantOneCall(t, h, "aborted")
}

func TestCallIsLoggedWhenTheServerBreaksTheStream(t *testing.T) {
	h := newHub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		startEvents(w)
		panic(http.ErrAbortHandler)
	}), true)
	h.seedSampleTools(t)
	reader := h.token(t, "hub-reader", "mcp-sample-read")
	h.putPAT(t, reader, "pat-1")

	resp, err := startCall(context.Background(), h, reader)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Error("the client was not told that the stream broke")
	}
	wantOneCall(t, h, "aborted")
}

func TestCallTheClientLeavesBeforeTheAnswerIsNotLoggedAsOK(t *testing.T) {
	reached := make(chan struct{})
	h := newHub(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(reached)
		<-r.Context().Done()
	}), true)
	h.seedSampleTools(t)
	reader := h.token(t, "hub-reader", "mcp-sample-read")
	h.putPAT(t, reader, "pat-1")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-reached
		cancel()
	}()
	if resp, err := startCall(ctx, h, reader); err == nil {
		resp.Body.Close()
		t.Fatal("the call was answered")
	}
	wantOneCall(t, h, "aborted")
}
