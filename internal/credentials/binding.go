package credentials

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"

	"github.com/aiwcorpo/mcp-hub/internal/store"
)

// ErrBindingMismatch means a stored secret was saved for another origin, kind
// or OAuth client than the server has now, or carries no binding at all, so it
// must not be sent anywhere.
var ErrBindingMismatch = errors.New("stored secret is bound to a different server configuration")

// Kinds of secret a binding is recorded for. The user credentials use the
// credential kind of the server ("pat", "oauth").
const (
	bindIntermediary = "intermediary"
	bindOAuthClient  = "oauth-client"
)

// Binding is what a stored secret was saved for. It lives in the same vault
// entry as the secret, so both come from one KV write and an edit of the
// server row in Postgres cannot make a secret look like it belongs to a new
// configuration. Reads compare it with the current server row.
//
// Entries written before bindings existed have none. Their provenance cannot
// be known: the write-time checks that protected them left race windows, and
// accepting them once would bless whatever a past race stored. They count as
// mismatched, so users reconnect and administrators enter the secrets again.
type Binding struct {
	// Origin is scheme://host[:port], lowercased, of the server URL. The OAuth
	// client secret goes to the token endpoint only and carries none.
	Origin string
	// Kind is the credential kind, or "intermediary" / "oauth-client".
	Kind     string
	TokenURL string
	ClientID string
}

const (
	bindOriginField   = "bind_origin"
	bindKindField     = "bind_kind"
	bindEndpointField = "bind_token_url"
	bindClientIDField = "bind_client_id"
)

// Origin returns scheme://host[:port] of a URL, lowercased.
func Origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return strings.ToLower(raw)
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// UserBinding is the binding of a user's PAT or OAuth token for the server as
// it is now. A server whose kind is "none" yields a kind no stored credential
// has, so every credential of such a server mismatches.
func UserBinding(srv store.Server) Binding {
	b := Binding{Origin: Origin(srv.URL), Kind: srv.CredentialKind}
	if srv.CredentialKind == store.KindOAuth {
		b.TokenURL, b.ClientID = srv.OAuth.TokenURL, srv.OAuth.ClientID
	}
	return b
}

// IntermediaryBinding is the binding of the intermediary client secret. The
// origin is part of it because the minted token is relayed to the server URL,
// so a secret must not outlive a move of the server to another origin.
func IntermediaryBinding(srv store.Server) Binding {
	return Binding{Origin: Origin(srv.URL), Kind: bindIntermediary, TokenURL: srv.Intermediary.TokenURL, ClientID: srv.Intermediary.ClientID}
}

// OAuthClientBinding is the binding of the OAuth client secret.
func OAuthClientBinding(srv store.Server) Binding {
	return Binding{Kind: bindOAuthClient, TokenURL: srv.OAuth.TokenURL, ClientID: srv.OAuth.ClientID}
}

func (b Binding) fields() map[string]string {
	return map[string]string{bindOriginField: b.Origin, bindKindField: b.Kind, bindEndpointField: b.TokenURL, bindClientIDField: b.ClientID}
}

func bindingOf(data map[string]string) (Binding, bool) {
	kind, ok := data[bindKindField]
	if !ok || kind == "" {
		return Binding{}, false
	}
	return Binding{Origin: data[bindOriginField], Kind: kind, TokenURL: data[bindEndpointField], ClientID: data[bindClientIDField]}, true
}

// withBinding adds the binding fields to the data of a vault entry.
func withBinding(data map[string]string, b Binding) map[string]string {
	for k, v := range b.fields() {
		data[k] = v
	}
	return data
}

// mismatch names the parts of the binding that differ, or "" when the entry
// is bound to want. The values are left out of the answer on purpose: it goes
// to logs, and a token URL can carry a tenant name.
func mismatch(data map[string]string, want Binding) string {
	got, ok := bindingOf(data)
	if !ok {
		return "unbound"
	}
	var diff []string
	if got.Origin != want.Origin {
		diff = append(diff, "origin")
	}
	if got.Kind != want.Kind {
		diff = append(diff, "kind")
	}
	if got.TokenURL != want.TokenURL {
		diff = append(diff, "tokenUrl")
	}
	if got.ClientID != want.ClientID {
		diff = append(diff, "clientId")
	}
	return strings.Join(diff, ",")
}

// onceLog logs a mismatch of one secret once per distinct finding, so a
// relay that keeps asking does not flood the log.
type onceLog struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func (o *onceLog) first(key string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seen == nil {
		o.seen = map[string]struct{}{}
	}
	if _, dup := o.seen[key]; dup {
		return false
	}
	if len(o.seen) > 1000 {
		clear(o.seen)
	}
	o.seen[key] = struct{}{}
	return true
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// currentServer returns the server row a secret is compared with. A server
// that is gone leaves nothing to be connected to.
func (s *Service) currentServer(ctx context.Context, serverID string) (store.Server, error) {
	srv, err := s.Store.GetServer(ctx, serverID)
	if errors.Is(err, store.ErrNotFound) {
		return srv, ErrNotConnected
	}
	return srv, err
}

// checkAdminSecret refuses an administrator secret (intermediary or OAuth
// client) whose binding does not match the snapshot the caller sends it to or
// the row as it is now. It does not delete: the entry is replaced when the
// administrator saves the secret again, and a delete here could remove a
// secret written a moment ago for the new row.
func (s *Service) checkAdminSecret(serverID string, data map[string]string, snap, cur Binding) error {
	diff := mismatch(data, cur)
	if diff == "" {
		diff = mismatch(data, snap)
	}
	if diff == "" {
		return nil
	}
	if s.mismatches.first(serverID + "\x00" + snap.Kind + "\x00" + diff) {
		s.log().Warn("credentials: secret refused, its binding does not match the server", "server", serverID, "secret", snap.Kind, "differs", diff)
	}
	return ErrBindingMismatch
}
