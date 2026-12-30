package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// startServer runs h the way serve does, with a base context that cancels
// every request.
func startServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, context.CancelFunc) {
	t.Helper()
	baseCtx, cancel := context.WithCancel(context.Background())
	srv := httptest.NewUnstartedServer(h)
	srv.Config.BaseContext = func(net.Listener) context.Context { return baseCtx }
	srv.Start()
	t.Cleanup(srv.Close)
	t.Cleanup(cancel)
	return srv, cancel
}

func TestShutdownLetsARunningRequestFinish(t *testing.T) {
	reached := make(chan struct{})
	srv, cancelRequests := startServer(t, func(w http.ResponseWriter, r *http.Request) {
		close(reached)
		select {
		case <-time.After(200 * time.Millisecond):
			_, _ = io.WriteString(w, "done")
		case <-r.Context().Done():
		}
	})
	body := make(chan string, 1)
	go func() {
		resp, err := http.Get(srv.URL)
		if err != nil {
			body <- err.Error()
			return
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		body <- string(raw)
	}()
	<-reached

	if err := shutdown(srv.Config, cancelRequests, 5*time.Second, time.Second); err != nil {
		t.Fatal(err)
	}
	if got := <-body; got != "done" {
		t.Fatalf("answer = %q, want the complete one", got)
	}
}

func TestShutdownCancelsARequestThatOutlivesTheGracePeriod(t *testing.T) {
	reached, returned := make(chan struct{}), make(chan struct{})
	srv, cancelRequests := startServer(t, func(_ http.ResponseWriter, r *http.Request) {
		defer close(returned)
		close(reached)
		<-r.Context().Done()
	})
	go func() {
		if resp, err := http.Get(srv.URL); err == nil {
			resp.Body.Close()
		}
	}()
	<-reached

	if err := shutdown(srv.Config, cancelRequests, 50*time.Millisecond, 5*time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the end of the grace period", err)
	}
	select {
	case <-returned:
	default:
		t.Fatal("shutdown returned before the canceled request did")
	}
}
