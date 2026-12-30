-- +goose Up
-- RFC 9207: the issuer of the authorization server of a user OAuth server, and
-- whether that server announced that it adds iss to authorization responses.
-- Both are optional; an empty issuer means the hub cannot compare iss.
ALTER TABLE servers
    ADD COLUMN oauth_issuer                    text    NOT NULL DEFAULT '',
    ADD COLUMN oauth_iss_parameter_supported   boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE servers
    DROP COLUMN oauth_iss_parameter_supported,
    DROP COLUMN oauth_issuer;
