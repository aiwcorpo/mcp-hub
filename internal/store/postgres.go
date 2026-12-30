package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

const pgUniqueViolation = "23505"

// Postgres is the Store backed by a pgx pool.
type Postgres struct {
	pool *pgxpool.Pool
}

// Open connects to Postgres and applies the pending migrations.
func Open(ctx context.Context, dsn string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("connect to postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	if err := migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &Postgres{pool: pool}, nil
}

func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		return err
	}
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	p, err := goose.NewProvider(goose.DialectPostgres, db, sub)
	if err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	return nil
}

// Close releases the pool.
func (p *Postgres) Close() { p.pool.Close() }

func mapErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == pgUniqueViolation {
		return ErrExists
	}
	return err
}

func (p *Postgres) inTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const serverColumns = "id, display_name, url, credential_kind, intermediary_token_url, intermediary_client_id, intermediary_scope, intermediary_audience, oauth_authorization_url, oauth_token_url, oauth_client_id, oauth_scope, oauth_resource, oauth_issuer, oauth_iss_parameter_supported, created_by, created_at, updated_at"

func scanServer(row pgx.Row) (Server, error) {
	var s Server
	err := row.Scan(&s.ID, &s.DisplayName, &s.URL, &s.CredentialKind, &s.Intermediary.TokenURL, &s.Intermediary.ClientID, &s.Intermediary.Scope, &s.Intermediary.Audience, &s.OAuth.AuthorizationURL, &s.OAuth.TokenURL, &s.OAuth.ClientID, &s.OAuth.Scope, &s.OAuth.Resource, &s.OAuth.Issuer, &s.OAuth.IssParameterSupported, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt)
	return s, mapErr(err)
}

func appendAdminTx(ctx context.Context, tx pgx.Tx, e AdminEntry) error {
	detail, err := json.Marshal(nonNilDetail(e.Detail))
	if err != nil {
		return err
	}
	at := e.At
	if at.IsZero() {
		at = time.Now()
	}
	_, err = tx.Exec(ctx, `INSERT INTO admin_log (at, actor_sub, actor_name, action, target_type, target_id, detail)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, at, e.ActorSub, e.ActorName, e.Action, e.TargetType, e.TargetID, detail)
	return err
}

func nonNilDetail(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func (p *Postgres) CreateServer(ctx context.Context, s Server, audit AdminEntry) (Server, error) {
	var out Server
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = scanServer(tx.QueryRow(ctx, `INSERT INTO servers (id, display_name, url, credential_kind, intermediary_token_url, intermediary_client_id, intermediary_scope, intermediary_audience,
			oauth_authorization_url, oauth_token_url, oauth_client_id, oauth_scope, oauth_resource, oauth_issuer, oauth_iss_parameter_supported, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) RETURNING `+serverColumns,
			s.ID, s.DisplayName, s.URL, s.CredentialKind, s.Intermediary.TokenURL, s.Intermediary.ClientID, s.Intermediary.Scope, s.Intermediary.Audience,
			s.OAuth.AuthorizationURL, s.OAuth.TokenURL, s.OAuth.ClientID, s.OAuth.Scope, s.OAuth.Resource, s.OAuth.Issuer, s.OAuth.IssParameterSupported, s.CreatedBy))
		if err != nil {
			return err
		}
		return appendAdminTx(ctx, tx, audit)
	})
	return out, err
}

func (p *Postgres) GetServer(ctx context.Context, id string) (Server, error) {
	return scanServer(p.pool.QueryRow(ctx, `SELECT `+serverColumns+` FROM servers WHERE id = $1`, id))
}

func (p *Postgres) ListServers(ctx context.Context) ([]Server, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+serverColumns+` FROM servers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Server
	for rows.Next() {
		s, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *Postgres) UpdateServer(ctx context.Context, s Server, audit AdminEntry) (Server, error) {
	var out Server
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = scanServer(tx.QueryRow(ctx, `UPDATE servers SET display_name = $2, url = $3, credential_kind = $4,
			intermediary_token_url = $5, intermediary_client_id = $6, intermediary_scope = $7, intermediary_audience = $8,
			oauth_authorization_url = $9, oauth_token_url = $10, oauth_client_id = $11, oauth_scope = $12, oauth_resource = $13, oauth_issuer = $14, oauth_iss_parameter_supported = $15, updated_at = now()
			WHERE id = $1 RETURNING `+serverColumns, s.ID, s.DisplayName, s.URL, s.CredentialKind,
			s.Intermediary.TokenURL, s.Intermediary.ClientID, s.Intermediary.Scope, s.Intermediary.Audience,
			s.OAuth.AuthorizationURL, s.OAuth.TokenURL, s.OAuth.ClientID, s.OAuth.Scope, s.OAuth.Resource, s.OAuth.Issuer, s.OAuth.IssParameterSupported))
		if err != nil {
			return err
		}
		return appendAdminTx(ctx, tx, audit)
	})
	return out, err
}

func (p *Postgres) DeleteServer(ctx context.Context, id string, audit AdminEntry) error {
	return p.inTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM servers WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return appendAdminTx(ctx, tx, audit)
	})
}

const toolColumns = "server_id, name, description, annotations, proposed_class, class, overridden, first_seen, last_seen"

func scanTool(row pgx.Row) (Tool, error) {
	var t Tool
	var ann []byte
	err := row.Scan(&t.ServerID, &t.Name, &t.Description, &ann, &t.ProposedClass, &t.Class, &t.Overridden, &t.FirstSeen, &t.LastSeen)
	if err != nil {
		return t, mapErr(err)
	}
	// Postgres prints jsonb in its own layout; the memory store and the API return compact JSON.
	t.Annotations = NormalizeAnnotations(ann)
	return t, nil
}

func (p *Postgres) SyncTools(ctx context.Context, serverID string, seen []ToolSeen, decide ToolDecider) ([]Tool, []AdminEntry, error) {
	seen = DedupeSeen(seen)
	names := make([]string, len(seen))
	for i, s := range seen {
		names[i] = s.Name
	}
	var out []Tool
	var entries []AdminEntry
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		out, entries = nil, nil
		rows, err := tx.Query(ctx, `SELECT `+toolColumns+` FROM tools WHERE server_id = $1 AND name = ANY($2) FOR UPDATE`, serverID, names)
		if err != nil {
			return err
		}
		existing := map[string]Tool{}
		for rows.Next() {
			t, err := scanTool(rows)
			if err != nil {
				rows.Close()
				return err
			}
			existing[t.Name] = t
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, s := range seen {
			var cur *Tool
			if t, ok := existing[s.Name]; ok {
				cur = &t
			}
			decided, es := decide(cur, s)
			if NeedsWrite(cur, decided) {
				ann := decided.Annotations
				if len(ann) == 0 {
					ann = json.RawMessage("{}")
				}
				// Two first listings of a new tool can both reach the insert; the
				// later one overwrites with the same proposal.
				_, err := tx.Exec(ctx, `INSERT INTO tools (server_id, name, description, annotations, proposed_class, class, overridden, first_seen, last_seen)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
					ON CONFLICT (server_id, name) DO UPDATE SET description = EXCLUDED.description, annotations = EXCLUDED.annotations,
						proposed_class = EXCLUDED.proposed_class, class = EXCLUDED.class, overridden = EXCLUDED.overridden, last_seen = EXCLUDED.last_seen`,
					serverID, s.Name, decided.Description, ann, decided.ProposedClass, decided.Class, decided.Overridden, decided.FirstSeen, decided.LastSeen)
				if err != nil {
					return err
				}
			}
			for _, e := range es {
				if err := appendAdminTx(ctx, tx, e); err != nil {
					return err
				}
				entries = append(entries, e)
			}
			out = append(out, decided)
		}
		return nil
	})
	if err != nil {
		return nil, nil, mapErr(err)
	}
	return out, entries, nil
}

func (p *Postgres) GetTool(ctx context.Context, serverID, name string) (Tool, error) {
	return scanTool(p.pool.QueryRow(ctx, `SELECT `+toolColumns+` FROM tools WHERE server_id = $1 AND name = $2`, serverID, name))
}

func (p *Postgres) ListTools(ctx context.Context, serverID string) ([]Tool, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+toolColumns+` FROM tools WHERE server_id = $1 ORDER BY name`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tool
	for rows.Next() {
		t, err := scanTool(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *Postgres) changeTool(ctx context.Context, serverID, name string, audit ToolChange, set string, args ...any) (Tool, error) {
	var out Tool
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		before, err := scanTool(tx.QueryRow(ctx, `SELECT `+toolColumns+` FROM tools WHERE server_id = $1 AND name = $2 FOR UPDATE`, serverID, name))
		if err != nil {
			return err
		}
		out, err = scanTool(tx.QueryRow(ctx, `UPDATE tools SET `+set+` WHERE server_id = $1 AND name = $2 RETURNING `+toolColumns, append([]any{serverID, name}, args...)...))
		if err != nil {
			return err
		}
		return appendAdminTx(ctx, tx, audit(before, out))
	})
	return out, err
}

func (p *Postgres) SetToolClass(ctx context.Context, serverID, name, class string, audit ToolChange) (Tool, error) {
	return p.changeTool(ctx, serverID, name, audit, `class = $3, overridden = true`, class)
}

func (p *Postgres) ClearToolOverride(ctx context.Context, serverID, name string, audit ToolChange) (Tool, error) {
	return p.changeTool(ctx, serverID, name, audit, `class = proposed_class, overridden = false`)
}

const credColumns = "user_sub, server_id, kind, vault_path, created_at, updated_at"

func scanCred(row pgx.Row) (CredentialRef, error) {
	var r CredentialRef
	err := row.Scan(&r.UserSub, &r.ServerID, &r.Kind, &r.VaultPath, &r.CreatedAt, &r.UpdatedAt)
	return r, mapErr(err)
}

func (p *Postgres) PutCredentialRef(ctx context.Context, r CredentialRef) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO credential_refs (user_sub, server_id, kind, vault_path)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_sub, server_id) DO UPDATE SET kind = EXCLUDED.kind, vault_path = EXCLUDED.vault_path, updated_at = now()`,
		r.UserSub, r.ServerID, r.Kind, r.VaultPath)
	return mapErr(err)
}

func (p *Postgres) GetCredentialRef(ctx context.Context, userSub, serverID string) (CredentialRef, error) {
	return scanCred(p.pool.QueryRow(ctx, `SELECT `+credColumns+` FROM credential_refs WHERE user_sub = $1 AND server_id = $2`, userSub, serverID))
}

func (p *Postgres) listCreds(ctx context.Context, where string, arg string) ([]CredentialRef, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+credColumns+` FROM credential_refs WHERE `+where+` ORDER BY server_id, user_sub`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CredentialRef
	for rows.Next() {
		r, err := scanCred(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Postgres) ListUserCredentialRefs(ctx context.Context, userSub string) ([]CredentialRef, error) {
	return p.listCreds(ctx, "user_sub = $1", userSub)
}

func (p *Postgres) ListServerCredentialRefs(ctx context.Context, serverID string) ([]CredentialRef, error) {
	return p.listCreds(ctx, "server_id = $1", serverID)
}

func (p *Postgres) DeleteCredentialRef(ctx context.Context, userSub, serverID string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM credential_refs WHERE user_sub = $1 AND server_id = $2`, userSub, serverID)
	return err
}

func (p *Postgres) DeleteCredentialRefAt(ctx context.Context, userSub, serverID string, updatedAt time.Time) (bool, error) {
	tag, err := p.pool.Exec(ctx, `DELETE FROM credential_refs WHERE user_sub = $1 AND server_id = $2 AND updated_at = $3`, userSub, serverID, updatedAt)
	return tag.RowsAffected() > 0, err
}

func (p *Postgres) DeleteServerCredentialRefs(ctx context.Context, serverID string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM credential_refs WHERE server_id = $1`, serverID)
	return err
}

func (p *Postgres) AppendCall(ctx context.Context, c Call) error {
	if c.At.IsZero() {
		c.At = time.Now()
	}
	_, err := p.pool.Exec(ctx, `INSERT INTO call_log (at, user_sub, user_name, server_id, tool, class, status, duration_ms, request_id, args_sha256)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		c.At, c.UserSub, c.UserName, c.ServerID, c.Tool, c.Class, c.Status, c.DurationMS, c.RequestID, c.ArgsSHA256)
	return err
}

func (p *Postgres) ListCalls(ctx context.Context, f CallFilter) ([]Call, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, at, user_sub, user_name, server_id, tool, class, status, duration_ms, request_id, args_sha256
		FROM call_log
		WHERE ($1 = '' OR server_id = $1) AND ($2 = '' OR user_sub = $2) AND ($3 = 0 OR id < $3)
		ORDER BY id DESC LIMIT $4`, f.ServerID, f.UserSub, f.BeforeID, ClampLimit(f.Limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Call
	for rows.Next() {
		var c Call
		if err := rows.Scan(&c.ID, &c.At, &c.UserSub, &c.UserName, &c.ServerID, &c.Tool, &c.Class, &c.Status, &c.DurationMS, &c.RequestID, &c.ArgsSHA256); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *Postgres) PurgeLogs(ctx context.Context, before time.Time) (int64, error) {
	tag, err := p.pool.Exec(ctx, `DELETE FROM call_log WHERE at < $1`, before)
	if err != nil {
		return 0, err
	}
	n := tag.RowsAffected()
	tag, err = p.pool.Exec(ctx, `DELETE FROM admin_log WHERE at < $1`, before)
	if err != nil {
		return n, err
	}
	return n + tag.RowsAffected(), nil
}

func (p *Postgres) AppendAdmin(ctx context.Context, e AdminEntry) error {
	return p.inTx(ctx, func(tx pgx.Tx) error { return appendAdminTx(ctx, tx, e) })
}

func (p *Postgres) ListAdmin(ctx context.Context, beforeID int64, limit int) ([]AdminEntry, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, at, actor_sub, actor_name, action, target_type, target_id, detail
		FROM admin_log WHERE ($1 = 0 OR id < $1) ORDER BY id DESC LIMIT $2`, beforeID, ClampLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminEntry
	for rows.Next() {
		var e AdminEntry
		var detail []byte
		if err := rows.Scan(&e.ID, &e.At, &e.ActorSub, &e.ActorName, &e.Action, &e.TargetType, &e.TargetID, &detail); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(detail, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (p *Postgres) SetLocalUser(ctx context.Context, username, passwordHash string) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO local_users (username, password_hash) VALUES ($1, $2)
		ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash`, username, passwordHash)
	return err
}

func (p *Postgres) GetLocalUserHash(ctx context.Context, username string) (string, error) {
	var h string
	err := p.pool.QueryRow(ctx, `SELECT password_hash FROM local_users WHERE username = $1`, username).Scan(&h)
	return h, mapErr(err)
}

func (p *Postgres) CreateSession(ctx context.Context, s Session) error {
	groups := s.Groups
	if groups == nil {
		groups = []string{}
	}
	_, err := p.pool.Exec(ctx, `INSERT INTO sessions (id_hash, subject, name, email, groups, local, csrf_token, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		s.IDHash, s.Subject, s.Name, s.Email, groups, s.Local, s.CSRFToken, s.CreatedAt, s.ExpiresAt)
	return mapErr(err)
}

func (p *Postgres) GetSession(ctx context.Context, idHash string) (Session, error) {
	var s Session
	err := p.pool.QueryRow(ctx, `SELECT id_hash, subject, name, email, groups, local, csrf_token, created_at, expires_at
		FROM sessions WHERE id_hash = $1`, idHash).
		Scan(&s.IDHash, &s.Subject, &s.Name, &s.Email, &s.Groups, &s.Local, &s.CSRFToken, &s.CreatedAt, &s.ExpiresAt)
	return s, mapErr(err)
}

func (p *Postgres) DeleteSession(ctx context.Context, idHash string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1`, idHash)
	return err
}

func (p *Postgres) PurgeSessions(ctx context.Context, now time.Time) (int64, error) {
	tag, err := p.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at < $1`, now)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// TruncateAll empties every table. Integration tests use it between cases; the
// application never calls it.
func (p *Postgres) TruncateAll(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, `TRUNCATE servers, tools, credential_refs, call_log, admin_log, local_users, sessions RESTART IDENTITY CASCADE`)
	return err
}
