// Package store persists servers, credential references, logs and portal
// sessions. Secrets never pass through it: Postgres keeps only references.
package store

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
)

// Credential kinds of a server.
const (
	KindPAT   = "pat"
	KindOAuth = "oauth"
	KindNone  = "none"
)

// Intermediary is the client-credentials configuration of the gateway or
// reverse proxy in front of a server. The client secret is in OpenBao.
type Intermediary struct {
	TokenURL string
	ClientID string
	Scope    string
	Audience string
}

// Enabled reports whether the server sits behind an intermediary.
func (i Intermediary) Enabled() bool { return i.TokenURL != "" }

// OAuth is the OAuth client the hub uses to obtain tokens for users of a
// server of kind oauth. The client secret, when there is one, is in OpenBao.
type OAuth struct {
	AuthorizationURL string
	TokenURL         string
	ClientID         string
	Scope            string
	// Resource is the RFC 8707 resource indicator sent with the authorization
	// request. It is empty when the authorization server does not need one.
	Resource string
	// Issuer is the issuer identifier of the authorization server (RFC 8414).
	// When set, the callback requires that an iss parameter equals it. Empty
	// means unknown: iss then cannot be compared.
	Issuer string
	// IssParameterSupported mirrors authorization_response_iss_parameter_supported
	// (RFC 9207): the authorization server adds iss to every authorization
	// response, so a response without it is refused.
	IssParameterSupported bool
}

// Enabled reports whether the server has an OAuth client.
func (o OAuth) Enabled() bool { return o.TokenURL != "" }

// Server is one registered MCP server.
type Server struct {
	ID             string
	DisplayName    string
	URL            string
	CredentialKind string
	Intermediary   Intermediary
	OAuth          OAuth
	CreatedBy      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// CredentialRef points at a secret that one user stored in OpenBao.
type CredentialRef struct {
	UserSub   string
	ServerID  string
	Kind      string
	VaultPath string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Call is one line of the call log.
type Call struct {
	ID         int64
	At         time.Time
	UserSub    string
	UserName   string
	ServerID   string
	Tool       string
	Class      string
	Status     string
	DurationMS int64
	RequestID  string
	ArgsSHA256 string
}

// CallFilter narrows ListCalls. Zero values mean no restriction.
type CallFilter struct {
	ServerID string
	UserSub  string
	// BeforeID returns only entries with a smaller id, for paging.
	BeforeID int64
	Limit    int
}

// AdminEntry is one line of the admin log.
type AdminEntry struct {
	ID         int64
	At         time.Time
	ActorSub   string
	ActorName  string
	Action     string
	TargetType string
	TargetID   string
	Detail     map[string]any
}

// Session is a server-side portal session.
type Session struct {
	IDHash    string
	Subject   string
	Name      string
	Email     string
	Groups    []string
	Local     bool
	CSRFToken string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Store is the persistence used by the app. The audit entry passed to a
// mutating method is written in the same transaction as the change.
type Store interface {
	CreateServer(ctx context.Context, s Server, audit AdminEntry) (Server, error)
	GetServer(ctx context.Context, id string) (Server, error)
	ListServers(ctx context.Context) ([]Server, error)
	UpdateServer(ctx context.Context, s Server, audit AdminEntry) (Server, error)
	// DeleteServer removes the server and its credential references.
	DeleteServer(ctx context.Context, id string, audit AdminEntry) error

	// SyncTools reconciles the listed tools of a server with the stored rows
	// in one transaction and returns the resulting rows and the admin log
	// entries it wrote, in the order of seen. A name listed twice counts once.
	SyncTools(ctx context.Context, serverID string, seen []ToolSeen, decide ToolDecider) ([]Tool, []AdminEntry, error)
	GetTool(ctx context.Context, serverID, name string) (Tool, error)
	ListTools(ctx context.Context, serverID string) ([]Tool, error)
	// SetToolClass stores an administrator's decision and marks the tool as overridden.
	SetToolClass(ctx context.Context, serverID, name, class string, audit ToolChange) (Tool, error)
	// ClearToolOverride drops the override and adopts the proposed class.
	ClearToolOverride(ctx context.Context, serverID, name string, audit ToolChange) (Tool, error)

	PutCredentialRef(ctx context.Context, r CredentialRef) error
	GetCredentialRef(ctx context.Context, userSub, serverID string) (CredentialRef, error)
	ListUserCredentialRefs(ctx context.Context, userSub string) ([]CredentialRef, error)
	ListServerCredentialRefs(ctx context.Context, serverID string) ([]CredentialRef, error)
	DeleteCredentialRef(ctx context.Context, userSub, serverID string) error
	// DeleteCredentialRefAt drops the reference only while it still has the
	// given UpdatedAt, so a credential stored again meanwhile survives. It
	// reports whether a row was removed.
	DeleteCredentialRefAt(ctx context.Context, userSub, serverID string, updatedAt time.Time) (bool, error)
	// DeleteServerCredentialRefs drops every reference of a server, used when
	// its credential kind changes.
	DeleteServerCredentialRefs(ctx context.Context, serverID string) error

	AppendCall(ctx context.Context, c Call) error
	ListCalls(ctx context.Context, f CallFilter) ([]Call, error)
	PurgeLogs(ctx context.Context, before time.Time) (int64, error)
	AppendAdmin(ctx context.Context, e AdminEntry) error
	ListAdmin(ctx context.Context, beforeID int64, limit int) ([]AdminEntry, error)

	// SetLocalUser creates the user or replaces its password hash.
	SetLocalUser(ctx context.Context, username, passwordHash string) error
	GetLocalUserHash(ctx context.Context, username string) (string, error)

	CreateSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, idHash string) (Session, error)
	DeleteSession(ctx context.Context, idHash string) error
	PurgeSessions(ctx context.Context, now time.Time) (int64, error)

	Close()
}

// DefaultLimit and MaxLimit bound list queries.
const (
	DefaultLimit = 100
	MaxLimit     = 500
)

// ClampLimit applies the default and the maximum to a requested page size.
func ClampLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultLimit
	case n > MaxLimit:
		return MaxLimit
	}
	return n
}
