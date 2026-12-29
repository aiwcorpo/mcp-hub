// Package probe calls the sample server's countdown tool through any MCP
// endpoint and records when each progress notification arrives.
package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Result describes one countdown call.
type Result struct {
	Tools       []string
	ProgressAt  []time.Duration // arrival of each progress notification, measured from the start of the call
	CallTook    time.Duration
	FinalSteps  int
	ReadOnly    map[string]bool
	GreetResult string
}

// Run connects to endpoint, lists tools, calls greet, then calls countdown with
// a progress token.
func Run(ctx context.Context, endpoint string, hc *http.Client, steps int, delay time.Duration) (*Result, error) {
	var (
		mu       sync.Mutex
		arrivals []time.Duration
		start    time.Time
	)

	client := mcp.NewClient(&mcp.Implementation{Name: "probe", Version: "0.1.0"}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, _ *mcp.ProgressNotificationClientRequest) {
			mu.Lock()
			defer mu.Unlock()
			arrivals = append(arrivals, time.Since(start))
		},
	})
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: hc, DisableStandaloneSSE: true}, nil)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	defer session.Close()

	res := &Result{ReadOnly: map[string]bool{}}

	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("tools/list: %w", err)
	}
	for _, t := range tools.Tools {
		res.Tools = append(res.Tools, t.Name)
		res.ReadOnly[t.Name] = t.Annotations != nil && t.Annotations.ReadOnlyHint
	}

	greet, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "greet", Arguments: map[string]any{"name": "hub"}})
	if err != nil {
		return nil, fmt.Errorf("greet: %w", err)
	}
	var hello struct {
		Message string `json:"message"`
	}
	if err := decodeStructured(greet.StructuredContent, &hello); err != nil {
		return nil, fmt.Errorf("greet result: %w", err)
	}
	res.GreetResult = hello.Message

	params := &mcp.CallToolParams{
		Name:      "countdown",
		Arguments: map[string]any{"steps": steps, "delay_ms": delay.Milliseconds()},
	}
	params.SetProgressToken("probe-1")

	start = time.Now()
	out, err := session.CallTool(ctx, params)
	res.CallTook = time.Since(start)
	if err != nil {
		return nil, fmt.Errorf("countdown: %w", err)
	}
	if out.IsError {
		return nil, fmt.Errorf("countdown returned a tool error")
	}
	var final struct {
		Steps int `json:"steps"`
	}
	if err := decodeStructured(out.StructuredContent, &final); err != nil {
		return nil, fmt.Errorf("countdown result: %w", err)
	}
	res.FinalSteps = final.Steps

	mu.Lock()
	res.ProgressAt = append(res.ProgressAt, arrivals...)
	mu.Unlock()
	return res, nil
}

// Streamed reports whether progress arrived while the call was still running,
// spread over time, rather than in one burst when the call finished.
func (r *Result) Streamed(steps int, delay time.Duration) error {
	if len(r.ProgressAt) != steps {
		return fmt.Errorf("got %d progress notifications, want %d", len(r.ProgressAt), steps)
	}
	first, last := r.ProgressAt[0], r.ProgressAt[len(r.ProgressAt)-1]
	if first > r.CallTook/2 {
		return fmt.Errorf("first progress arrived at %s of a %s call", first, r.CallTook)
	}
	minSpread := delay * time.Duration(steps-1) / 2
	if last-first < minSpread {
		return fmt.Errorf("progress arrived in a burst: %s between first and last, want at least %s", last-first, minSpread)
	}
	return nil
}

func decodeStructured(v any, into any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}
