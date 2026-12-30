// Package conntest checks a registered server step by step, so that an
// administrator sees which link of the chain breaks: DNS, TLS, the token of the
// intermediary, the MCP handshake, the list of tools.
package conntest

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/credentials"
	"github.com/aiwcorpo/mcp-hub/internal/intermediary"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
	"github.com/aiwcorpo/mcp-hub/internal/store"
	"github.com/aiwcorpo/mcp-hub/internal/upstream"
)

// Step names, in the order they run.
const (
	StepDNS               = "dns"
	StepTLS               = "tls"
	StepIntermediaryToken = "intermediary_token"
	StepInitialize        = "initialize"
	StepToolsList         = "tools_list"
)

// Statuses of a step.
const (
	StatusOK      = "ok"
	StatusFailed  = "failed"
	StatusSkipped = "skipped"
)

const (
	maxPages     = 20
	TotalTimeout = 30 * time.Second
)

// Step is the outcome of one check.
type Step struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Message    string `json:"message"`
	DurationMS int64  `json:"durationMs"`
}

// Result is the outcome of a test. Failure is the first failure in words and
// empty when everything worked.
type Result struct {
	OK        bool   `json:"ok"`
	Steps     []Step `json:"steps"`
	Failure   string `json:"failure"`
	ToolCount int    `json:"toolCount"`
}

// Tokens gives a fresh token of an intermediary.
type Tokens interface {
	Fresh(ctx context.Context, srv store.Server) (intermediary.Token, error)
}

// PATs gives the token a user stored for a server.
type PATs interface {
	GetPAT(ctx context.Context, userSub string, srv store.Server) (string, error)
}

// OAuthTokens gives the access token of a user on a server of kind oauth.
type OAuthTokens interface {
	AccessToken(ctx context.Context, srv store.Server, userSub string) (string, error)
}

// Catalog records the tools a server listed, so that the administrator can set
// their classes right after a test.
type Catalog interface {
	Sync(ctx context.Context, serverID string, seen []store.ToolSeen) ([]store.Tool, error)
}

// Tester runs connection tests.
type Tester struct {
	Guard        *netguard.Policy
	Intermediary Tokens
	PATs         PATs
	OAuth        OAuthTokens
	// Catalog is optional; without it the test only counts the tools.
	Catalog Catalog
	Version string
}

type skip string

func (s skip) Error() string { return string(s) }

// Run tests the server with the credentials of the user userSub, who is the
// administrator that asked.
func (t *Tester) Run(ctx context.Context, srv store.Server, userSub string) Result {
	ctx, cancel := context.WithTimeout(ctx, TotalTimeout)
	defer cancel()

	u, err := url.Parse(srv.URL)
	if err != nil || u.Hostname() == "" {
		return Result{Steps: []Step{{Name: StepDNS, Status: StatusFailed, Message: "the server URL is not valid"}}, Failure: "dns: the server URL is not valid"}
	}

	var interToken string
	client := &upstream.Client{HTTP: t.Guard.Client(0), Version: t.Version}
	key := upstream.Key{User: userSub, Server: "connection-test:" + srv.ID}
	var target upstream.Target
	toolCount := 0

	steps := []struct {
		name string
		do   func() (string, error)
	}{
		{StepDNS, func() (string, error) {
			addrs, err := t.Guard.Resolve(ctx, u.Hostname())
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%s resolves to %s", u.Hostname(), joinAddrs(addrs)), nil
		}},
		{StepTLS, func() (string, error) { return t.handshake(ctx, u) }},
		{StepIntermediaryToken, func() (string, error) {
			if !srv.Intermediary.Enabled() {
				return "", skip("the server has no intermediary")
			}
			tok, err := t.Intermediary.Fresh(ctx, srv)
			if err != nil {
				if errors.Is(err, credentials.ErrNoIntermediarySecret) {
					return "", errors.New("the client secret of the intermediary is not stored, save the server again with the client secret")
				}
				if errors.Is(err, credentials.ErrBindingMismatch) {
					return "", errors.New("the stored client secret of the intermediary was saved for another token URL or client id, save the server again with the client secret")
				}
				return "", err
			}
			interToken = tok.Value
			return fmt.Sprintf("the token endpoint issued a token valid for %d s", int(tok.ExpiresIn.Seconds())), nil
		}},
		{StepInitialize, func() (string, error) {
			var userToken, userType string
			switch srv.CredentialKind {
			case store.KindPAT:
				var err error
				if userToken, err = t.PATs.GetPAT(ctx, userSub, srv); errors.Is(err, credentials.ErrNotConnected) {
					return "", errors.New("you have not stored your own token for this server, store it and test again: the test connects as you")
				} else if err != nil {
					return "", fmt.Errorf("your token could not be read from the credential store: %w", err)
				}
				userType = upstream.CredentialTypeSecret
			case store.KindOAuth:
				var err error
				if userToken, err = t.OAuth.AccessToken(ctx, srv, userSub); errors.Is(err, credentials.ErrNotConnected) {
					return "", errors.New("you have not connected your account to this server, connect it in the portal and test again: the test connects as you")
				} else if err != nil {
					return "", fmt.Errorf("your access token could not be obtained: %w", err)
				}
				userType = upstream.CredentialTypeOAuth
			}
			target = upstream.NewTarget(srv.URL, interToken, userToken, userType)
			protocol, err := client.Initialize(ctx, key, target)
			if err != nil {
				return "", t.explainCall(srv, err)
			}
			return "the server accepted initialize, protocol version " + protocol, nil
		}},
		{StepToolsList, func() (string, error) {
			var seen []store.ToolSeen
			cursor := ""
			for range maxPages {
				params := map[string]any{}
				if cursor != "" {
					params["cursor"] = cursor
				}
				raw, err := client.Call(ctx, key, target, "tools/list", params, nil)
				if err != nil {
					return "", t.explainCall(srv, err)
				}
				var page struct {
					Tools      []json.RawMessage `json:"tools"`
					NextCursor string            `json:"nextCursor"`
				}
				if err := json.Unmarshal(raw, &page); err != nil {
					return "", errors.New("the answer to tools/list is not a list of tools")
				}
				toolCount += len(page.Tools)
				for _, raw := range page.Tools {
					if tool, ok := access.ParseListedTool(raw); ok {
						seen = append(seen, tool)
					}
				}
				if cursor = page.NextCursor; cursor == "" {
					break
				}
			}
			if t.Catalog != nil {
				if _, err := t.Catalog.Sync(ctx, srv.ID, seen); err != nil {
					return "", fmt.Errorf("the tools could not be recorded for their classes: %w", err)
				}
			}
			return "the server lists " + plural(toolCount, "tool", "tools"), nil
		}},
	}

	defer func() {
		// The run's own context may be spent; the DELETE gets a short budget.
		cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer ccancel()
		client.Close(cctx, key, target)
	}()

	var res Result
	for _, s := range steps {
		if res.Failure != "" {
			res.Steps = append(res.Steps, Step{Name: s.name, Status: StatusSkipped, Message: "not run, an earlier step failed"})
			continue
		}
		start := time.Now()
		msg, err := s.do()
		step := Step{Name: s.name, Status: StatusOK, Message: msg, DurationMS: time.Since(start).Milliseconds()}
		var sk skip
		switch {
		case errors.As(err, &sk):
			step.Status, step.Message = StatusSkipped, string(sk)
		case err != nil:
			step.Status, step.Message = StatusFailed, words(err)
			res.Failure = s.name + ": " + step.Message
		}
		res.Steps = append(res.Steps, step)
	}
	res.OK = res.Failure == ""
	res.ToolCount = toolCount
	return res
}

// words explains transport errors, and leaves messages that were already
// written for people as they are.
func words(err error) string {
	var msg msgError
	if errors.As(err, &msg) {
		return string(msg)
	}
	return Explain(err)
}

type msgError string

func (m msgError) Error() string { return string(m) }

// explainCall words a failure of an MCP request. It returns a msgError so
// that words keeps it.
func (t *Tester) explainCall(srv store.Server, err error) error {
	var refused *upstream.RefusedError
	if errors.As(err, &refused) {
		if srv.Intermediary.Enabled() {
			return msgError(fmt.Sprintf("the server side answered %d: either the intermediary rejected its token or the server rejected your token passed in X-MCP-Credential", refused.Status))
		}
		return msgError(fmt.Sprintf("the server answered %d: it refused your token", refused.Status))
	}
	var rpc *upstream.RPCError
	if errors.As(err, &rpc) {
		return msgError(fmt.Sprintf("the server answered with a JSON-RPC error %d: %s", rpc.Code, rpc.Message))
	}
	return err
}

func (t *Tester) handshake(ctx context.Context, u *url.URL) (string, error) {
	if u.Scheme != "https" {
		return "", skip("the URL is plain http, there is no TLS to check")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	conn, err := t.Guard.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), RootCAs: t.Guard.RootCAs(), MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", err
	}
	st := tc.ConnectionState()
	msg := tls.VersionName(st.Version)
	if len(st.PeerCertificates) > 0 {
		msg += ", certificate valid until " + st.PeerCertificates[0].NotAfter.UTC().Format("2006-01-02")
	}
	return msg, nil
}
