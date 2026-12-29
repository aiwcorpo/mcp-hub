-- +goose Up
CREATE TABLE servers (
    id              text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{1,30}$'),
    display_name    text        NOT NULL CHECK (display_name <> ''),
    url             text        NOT NULL,
    credential_kind text        NOT NULL CHECK (credential_kind IN ('pat', 'none')),
    created_by      text        NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tools (
    server_id      text        NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    name           text        NOT NULL,
    description    text        NOT NULL DEFAULT '',
    annotations    jsonb       NOT NULL DEFAULT '{}',
    proposed_class text        NOT NULL CHECK (proposed_class IN ('read', 'write', 'destructive')),
    class          text        NOT NULL CHECK (class IN ('read', 'write', 'destructive')),
    overridden     boolean     NOT NULL DEFAULT false,
    first_seen     timestamptz NOT NULL DEFAULT now(),
    last_seen      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, name)
);

-- The secret itself lives in OpenBao under vault_path; this row is the reference.
CREATE TABLE credential_refs (
    user_sub   text        NOT NULL,
    server_id  text        NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    kind       text        NOT NULL CHECK (kind IN ('pat')),
    vault_path text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_sub, server_id)
);

-- No foreign key on server_id: calls to a deleted server stay in the log.
CREATE TABLE call_log (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    user_sub    text        NOT NULL,
    user_name   text        NOT NULL DEFAULT '',
    server_id   text        NOT NULL,
    tool        text        NOT NULL,
    class       text        NOT NULL DEFAULT '',
    status      text        NOT NULL,
    duration_ms bigint      NOT NULL,
    request_id  text        NOT NULL DEFAULT '',
    args_sha256 text        NOT NULL DEFAULT ''
);
CREATE INDEX call_log_at_idx ON call_log (at);

CREATE TABLE admin_log (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    actor_sub   text        NOT NULL,
    actor_name  text        NOT NULL DEFAULT '',
    action      text        NOT NULL,
    target_type text        NOT NULL,
    target_id   text        NOT NULL,
    detail      jsonb       NOT NULL DEFAULT '{}'
);
CREATE INDEX admin_log_at_idx ON admin_log (at);

CREATE TABLE local_users (
    username      text PRIMARY KEY,
    password_hash text        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    id_hash    text PRIMARY KEY,
    subject    text        NOT NULL,
    name       text        NOT NULL DEFAULT '',
    email      text        NOT NULL DEFAULT '',
    groups     text[]      NOT NULL DEFAULT '{}',
    local      boolean     NOT NULL DEFAULT false,
    csrf_token text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

-- +goose Down
DROP TABLE sessions;
DROP TABLE local_users;
DROP TABLE admin_log;
DROP TABLE call_log;
DROP TABLE credential_refs;
DROP TABLE tools;
DROP TABLE servers;
