-- +goose Up
-- The client secret of the OAuth client is in OpenBao, as are the tokens of
-- users; credential_refs keeps only the reference.
ALTER TABLE servers DROP CONSTRAINT servers_credential_kind_check;
ALTER TABLE servers
    ADD CONSTRAINT servers_credential_kind_check CHECK (credential_kind IN ('pat', 'oauth', 'none')),
    ADD COLUMN oauth_authorization_url text NOT NULL DEFAULT '',
    ADD COLUMN oauth_token_url         text NOT NULL DEFAULT '',
    ADD COLUMN oauth_client_id         text NOT NULL DEFAULT '',
    ADD COLUMN oauth_scope             text NOT NULL DEFAULT '',
    ADD COLUMN oauth_resource          text NOT NULL DEFAULT '',
    ADD CONSTRAINT servers_oauth_complete CHECK (
        credential_kind <> 'oauth' OR (oauth_authorization_url <> '' AND oauth_token_url <> '' AND oauth_client_id <> ''));

ALTER TABLE credential_refs DROP CONSTRAINT credential_refs_kind_check;
ALTER TABLE credential_refs ADD CONSTRAINT credential_refs_kind_check CHECK (kind IN ('pat', 'oauth'));

-- +goose Down
DELETE FROM credential_refs WHERE kind = 'oauth';
ALTER TABLE credential_refs DROP CONSTRAINT credential_refs_kind_check;
ALTER TABLE credential_refs ADD CONSTRAINT credential_refs_kind_check CHECK (kind IN ('pat'));

DELETE FROM servers WHERE credential_kind = 'oauth';
ALTER TABLE servers
    DROP CONSTRAINT servers_oauth_complete,
    DROP COLUMN oauth_resource,
    DROP COLUMN oauth_scope,
    DROP COLUMN oauth_client_id,
    DROP COLUMN oauth_token_url,
    DROP COLUMN oauth_authorization_url,
    DROP CONSTRAINT servers_credential_kind_check;
ALTER TABLE servers ADD CONSTRAINT servers_credential_kind_check CHECK (credential_kind IN ('pat', 'none'));
