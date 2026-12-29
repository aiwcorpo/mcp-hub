// Package sample is a small MCP server used by tests and the development
// stack. It has one read-only tool and one tool that reports progress.
package sample

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maxSteps   = 100
	maxDelayMS = 5000
)

type GreetInput struct {
	Name string `json:"name" jsonschema:"name of the person to greet"`
}

type GreetOutput struct {
	Message string `json:"message"`
}

type WipeInput struct {
	Item string `json:"item" jsonschema:"name of the item to delete"`
}

type WipeOutput struct {
	Deleted string `json:"deleted"`
}

type CountdownInput struct {
	Steps   int `json:"steps" jsonschema:"number of progress notifications to send, 1 to 100"`
	DelayMS int `json:"delay_ms" jsonschema:"pause between notifications in milliseconds, 0 to 5000"`
}

type CountdownOutput struct {
	Steps int `json:"steps"`
}

// NewServer returns the sample server with both tools registered.
func NewServer() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "sample", Version: "0.1.0"}, nil)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "greet",
		Description: "Returns a greeting for the given name.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, greet)

	notDestructive := false
	mcp.AddTool(s, &mcp.Tool{
		Name:        "countdown",
		Description: "Sends one progress notification per step, then returns the number of steps.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: &notDestructive},
	}, countdown)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "wipe",
		Description: "Pretends to delete an item and reports its name. It has no annotations on purpose.",
	}, wipe)

	return s
}

// Handler serves the sample server over Streamable HTTP.
func Handler() http.Handler {
	s := NewServer()
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
}

func greet(_ context.Context, _ *mcp.CallToolRequest, in GreetInput) (*mcp.CallToolResult, GreetOutput, error) {
	return nil, GreetOutput{Message: "hello, " + in.Name}, nil
}

func wipe(_ context.Context, _ *mcp.CallToolRequest, in WipeInput) (*mcp.CallToolResult, WipeOutput, error) {
	return nil, WipeOutput{Deleted: in.Item}, nil
}

func countdown(ctx context.Context, req *mcp.CallToolRequest, in CountdownInput) (*mcp.CallToolResult, CountdownOutput, error) {
	if in.Steps < 1 || in.Steps > maxSteps {
		return nil, CountdownOutput{}, fmt.Errorf("steps must be between 1 and %d", maxSteps)
	}
	if in.DelayMS < 0 || in.DelayMS > maxDelayMS {
		return nil, CountdownOutput{}, fmt.Errorf("delay_ms must be between 0 and %d", maxDelayMS)
	}

	token := req.Params.GetProgressToken()
	for i := 1; i <= in.Steps; i++ {
		if token != nil {
			err := req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{
				ProgressToken: token,
				Progress:      float64(i),
				Total:         float64(in.Steps),
				Message:       fmt.Sprintf("step %d of %d", i, in.Steps),
			})
			if err != nil {
				return nil, CountdownOutput{}, err
			}
		}
		select {
		case <-time.After(time.Duration(in.DelayMS) * time.Millisecond):
		case <-ctx.Done():
			return nil, CountdownOutput{}, ctx.Err()
		}
	}
	return nil, CountdownOutput{Steps: in.Steps}, nil
}
