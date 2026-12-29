-- +goose Up
-- The client secret of the intermediary is in OpenBao; an empty token URL means
-- the server has no intermediary.
ALTER TABLE servers
    ADD COLUMN intermediary_token_url text NOT NULL DEFAULT '',
    ADD COLUMN intermediary_client_id text NOT NULL DEFAULT '',
    ADD COLUMN intermediary_scope     text NOT NULL DEFAULT '',
    ADD COLUMN intermediary_audience  text NOT NULL DEFAULT '',
    ADD CONSTRAINT servers_intermediary_complete CHECK (intermediary_token_url = '' OR intermediary_client_id <> '');

-- +goose Down
ALTER TABLE servers
    DROP CONSTRAINT servers_intermediary_complete,
    DROP COLUMN intermediary_audience,
    DROP COLUMN intermediary_scope,
    DROP COLUMN intermediary_client_id,
    DROP COLUMN intermediary_token_url;
