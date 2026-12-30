# Architecture

The decisions and their reasons are in [design.md](design.md); the behavior of each function is in [behavior.md](behavior.md). This page is the map.

## Components

| Container | Image | Published | Volume |
| --- | --- | --- | --- |
| `app` | `mcp-hub`, one Go binary with the portal embedded | `MCP_HUB_PORT` (8443), TLS | `secrets` read-only |
| `postgres` | `postgres:18-alpine` | nothing | `pgdata`, `secrets` read-only |
| `openbao` | `openbao/openbao`, version pinned in `compose.yaml` | nothing | `bao-data` (Raft storage), `secrets` read-only |
| `init` | same image as `app`, command `init`, runs once | nothing | `secrets` read-write |
| `keycloak` | profile `idp` only, for installations without an IdP | behind `app` at `/auth` | database in the `keycloak` schema of the same Postgres |
| `keycloak-schema` | profile `idp` only, runs once | nothing | creates that schema |

- `init` generates on first start: the Postgres password, the OpenBao static seal key, the AppRole credentials of the app, a TLS certificate when none is given, and the password of the bootstrap admin (printed once to the log). It never overwrites an existing file.
- OpenBao unseals itself with a static key from the `secrets` volume, stores data with Raft in `bao-data`, and on its first start initializes itself: KV v2 at `mcp-hub/`, AppRole and a policy limited to that mount. No root token is kept.
- Postgres holds servers, tool classes, sessions, the call log and the admin log, and references to secrets. User credentials and intermediary secrets are in OpenBao only.
- The app is a single process: the portal (Angular, embedded), the REST API (`/api/v1`, described by `api/openapi.yaml`), the MCP relay (`/mcp`, `/mcp/<server>`), the OIDC login (`/auth/login`, `/auth/callback`, `/auth/logout`), the OAuth callback for user connections (`/oauth/callback/<server id>`, one redirect URI per server), the metadata for AI clients (`/.well-known/oauth-protected-resource`) and the probes (`/healthz`, `/readyz`). With `MCP_HUB_IDP_PROXY_URL` it also forwards the other `/auth/` paths to Keycloak.

## Networks

`compose.yaml` defines `internal`, a Docker network with `internal: true` that has no route out, and uses the default network for egress.

| Service | internal | default |
| --- | --- | --- |
| `app` | yes | yes (MCP servers, IdP, token endpoints; published port) |
| `keycloak` | yes | yes (LDAP, brokered IdPs) |
| `postgres`, `openbao`, `init`, `keycloak-schema` | yes | no |

Only the app port is published. Browsers reach Keycloak through the app, never directly. TLS ends in the app, with the certificate from `secrets` (your own, or the self-signed one `init` made).

## Flow 1: portal login

1. The browser opens `MCP_HUB_PUBLIC_URL`. The portal calls `/api/v1/session`, finds no session and shows the login page, which links to `/auth/login`.
2. `/auth/login` starts the OIDC authorization code flow with PKCE against `MCP_HUB_OIDC_ISSUER`. With the bundled Keycloak the browser is sent to `/auth/realms/<realm>/...`, which the app forwards to Keycloak. Keycloak either asks for a local password or sends the user on to the brokered IdP or the directory.
3. The IdP redirects to `/auth/callback`. The app exchanges the code, validates the ID token and reads the groups from the claim `MCP_HUB_GROUPS_CLAIM`.
4. The app creates a server-side session in Postgres and sets the `__Host-mcp_hub_session` cookie (Secure, HttpOnly, SameSite Lax). The session lives one hour; the groups come from the ID token, so a changed group takes effect at the next sign-in. Unsafe requests carry the CSRF token in `X-CSRF-Token`.
5. Membership in `mcp-admin` makes the user a portal administrator.

Only while no IdP is configured the portal offers the local `admin` login instead, and a local session is dropped when an IdP appears. See [identity.md](identity.md#first-portal-administrator).

## Flow 2: AI client call

1. The client calls `/mcp` or `/mcp/<server>` without a token and learns where the IdP is from `/.well-known/oauth-protected-resource`.
2. The user signs in at the IdP through the public client with PKCE; the client gets an access token with the audience `MCP_HUB_OIDC_AUDIENCE` and the `groups` claim.
3. The client sends the token to the hub. The hub validates issuer, audience, signature (keys from the IdP's JWKS) and expiry.
4. Groups become roles per server: `mcp-<server>-read`, `-write`, `-destructive`. A server without a group answers 404. `tools/list` is filtered by the role against the class of each tool and `tools/call` is checked again.
5. The hub reads the user's credential for the server from OpenBao: a PAT, or an OAuth access token it refreshes when needed. For a server behind an intermediary it fetches the intermediary token first (client credentials, cached in memory).
6. The hub relays the request to the server over Streamable HTTP, streaming SSE without buffering. The outbound address is checked and dialed as checked (`internal/netguard`). The token of the AI client is never forwarded; the headers sent are in [design.md](design.md#credentials-to-systems).
7. The hub writes a call log entry (user, server, tool, class, status, duration, request id, SHA-256 of the arguments) to Postgres and stdout.

A user with no stored credential for a server gets a tool error with a link to the "My connections" page.

## Source layout

| Path | Content |
| --- | --- |
| `cmd/mcp-hub` | `serve`, `init`, `version` |
| `api` | `openapi.yaml`, the only contract of the REST API, embedded in the binary |
| `internal/config` | environment parsing |
| `internal/store` | Postgres store, embedded migrations, in-memory store and the contract suite both pass |
| `internal/vault` | OpenBao client: AppRole login, renewal, KV v2 |
| `internal/access` | IdP discovery, access token validation, groups to roles |
| `internal/login` | portal login, sessions, CSRF, bootstrap admin |
| `internal/credentials` | PAT and intermediary secret storage across OpenBao and Postgres |
| `internal/oauth` | discovery of OAuth endpoints, connect flow with PKCE, refresh of user tokens |
| `internal/intermediary` | client credentials token of an intermediary |
| `internal/netguard` | outbound address control |
| `internal/conntest` | step by step connection test of a server |
| `internal/api` | REST handlers |
| `internal/mcp` | the `/mcp` gateway and relay |
| `internal/upstream` | the hub's own MCP client, used by the aggregated `/mcp` endpoint |
| `internal/calllog` | call log, admin log output, retention |
| `internal/web` | routes, health, proxy to the bundled Keycloak, the embedded portal |
| `internal/bootstrap` | the `init` command |
| `internal/idptest` | fake OIDC provider for tests |
| `web` | the portal (Angular) |
| `e2e` | sample MCP server, intermediary and OAuth stubs, probe, live scenarios |
| `deploy` | OpenBao configuration and policies, the bundled realm, the development realm |
| `offline`, `scripts` | bundle build and load, backup, restore, policy rollout |
