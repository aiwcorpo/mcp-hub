# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Releases carry the build provenance of their files as `mcp-hub-<version>.intoto.jsonl`, so the bundles, SBOMs and
  `SHA256SUMS` can be verified with `gh attestation verify --bundle` without the GitHub API. See SECURITY.md.
- Go fuzz tests for the inputs that come from outside: tool annotations and class reconciliation, the outbound address
  policy for other spellings of an address, the JSON-RPC request the hub authorizes, and the WWW-Authenticate header and
  resource check of OAuth discovery. A `fuzz` workflow runs each target for 20 s.

### Fixed

- A WWW-Authenticate parameter whose name is only whitespace ends the parsing of the header, like any other unreadable
  parameter, instead of being stored under an empty name.
- `offline/build.sh` reads the platform of each saved image from the archive instead of `docker image inspect
  --platform`, which needs Docker 28.1. The bundles job of the 0.0.1 release failed on the runner's Docker 28.0.4, so
  0.0.1 shipped without prebuilt offline bundles. The script now needs Docker 28.0 or newer and `jq`, and says so when the
  Engine API is older.

## [0.0.1] - 2026-12-30

First public version. It contains:

### Added

- A gateway between AI clients and MCP servers: `/mcp/<server>` relays Streamable HTTP with SSE passthrough, a 4 MiB
  request limit and no JSON-RPC batches; `/mcp` aggregates the servers a caller may see, with tools named
  `<server>__<tool>`.
- Access by IdP groups only: `mcp-<server>-read`, `-write`, `-destructive` and `mcp-admin`, with a configurable prefix and
  groups claim. AI clients present an IdP access token (issuer, audience, signature, expiry); the token is never
  forwarded to a server. RFC 9728 protected resource metadata for client discovery.
- Tool classes proposed from MCP annotations (read, write, destructive) and decided by an administrator; `tools/list` is
  filtered and `tools/call` is checked again.
- Credentials to the systems behind servers, stored in OpenBao: personal access tokens, user OAuth (authorization code
  with PKCE, discovery from RFC 9728 and RFC 8414 metadata or manual endpoints, refresh) and an intermediary with client
  credentials, alone or combined with a user credential.
- Every secret the hub stores is bound to what it was saved for: a user's PAT or OAuth token to the origin of the server
  and its credential kind (and, for OAuth, the token URL and client id), the intermediary secret and the OAuth client
  secret to their token URL and client id. The binding sits in the same OpenBao entry as the secret and is compared with
  the current server row on every read, refresh and status check; a mismatch means "not connected", deletes the
  credential and logs once, and a mismatched intermediary or client secret is not sent. The write-time checks stay as a
  second line. Entries without a binding count as mismatched.
- OAuth redirect URI per server (`<public URL>/oauth/callback/<server id>`), checked against the server of the flow before
  any code exchange, and RFC 9207 issuer checks: an optional stored issuer (filled by discovery, editable) that an `iss`
  parameter must equal, and a flag for authorization servers that announce
  `authorization_response_iss_parameter_supported`, which makes `iss` mandatory. The redirect URI to register at the
  authorization server is therefore different for every server.
- Outbound address control that resolves a host once, checks the address and dials it, with `MCP_HUB_UPSTREAM_ALLOW` and
  `MCP_HUB_EXTRA_CA_FILE` for private networks and private CAs.
- Step by step connection test of a server (DNS, TLS, intermediary token, `initialize`, `tools/list`).
- REST API described in `api/openapi.yaml`, call log and admin log in Postgres and as JSON lines on stdout, with
  retention.
- Angular portal, in English and Polish with light and dark theme, embedded in the Go binary: sign in, servers, add and test,
  tool classes, my connections, call log.
- Client snippets in the portal that carry the public client id of AI clients (`MCP_HUB_OIDC_PUBLIC_CLIENT_ID`, default
  `mcp-hub-cli`), since the hub does not register clients dynamically.
- OIDC login of the portal with a server-side session and CSRF protection; a bootstrap admin that works only until an IdP
  is configured.
- Compose stack with `app`, Postgres 18, OpenBao 2.7 (static seal, Raft, self-initialization) and a one-shot `init` that
  generates the secrets and a self-signed certificate; the profile `idp` adds Keycloak under `/auth` with an importable
  realm.
- Offline bundle (`offline/build.sh`) with `docker save` images, checksums and `load-images.sh`; backup and restore scripts
  for Postgres, the OpenBao snapshot and the `secrets` volume; `scripts/bao-policy.sh` for policy changes on upgrade.
- Development stack (`make up`, `make e2e`) with a sample MCP server and an intermediary stub; an OAuth stub for tests.
- `scripts/quickstart.sh`, which shows an allowed and a refused tool call on the development stack.
- Project documents: Apache-2.0 license, DCO sign-off, security policy, code of conduct.

[Unreleased]: https://github.com/aiwcorpo/mcp-hub/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/aiwcorpo/mcp-hub/releases/tag/v0.0.1
