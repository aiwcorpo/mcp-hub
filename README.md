# mcp-hub

[![CI](https://github.com/aiwcorpo/mcp-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/aiwcorpo/mcp-hub/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/aiwcorpo/mcp-hub)](https://github.com/aiwcorpo/mcp-hub/releases)
[![License](https://img.shields.io/github/license/aiwcorpo/mcp-hub)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/aiwcorpo/mcp-hub/badge)](https://scorecard.dev/viewer/?uri=github.com/aiwcorpo/mcp-hub)

A self-hosted MCP gateway: one endpoint for many MCP servers. Users sign in through OIDC (your IdP, or the bundled Keycloak), each user's credentials to the systems behind the servers are stored in OpenBao, and groups from the IdP decide who may see which server and which class of its tools.

```mermaid
flowchart LR
  client["AI client<br/>(Claude Code, Cursor, ...)"] -- "/mcp, IdP access token" --> hub
  browser["Browser"] -- "portal" --> hub
  subgraph stack ["mcp-hub stack"]
    hub["app<br/>gateway + portal"]
    pg[("Postgres")]
    bao[("OpenBao")]
    hub --> pg
    hub -- "user credentials" --> bao
  end
  hub -- "login, token validation" --- idp["IdP: your OIDC IdP, or Keycloak<br/>(profile idp, behind /auth)"]
  client -. "sign-in, PKCE" .-> idp
  browser -. "sign-in" .-> idp
  hub -- "Streamable HTTP" --> s1["MCP server A"]
  hub -- "Streamable HTTP" --> s2["MCP server B"]
```

## What it does

- Aggregates any MCP server that speaks Streamable HTTP. An administrator adds it by URL in the portal; nothing is listed in configuration files.
- Serves `/mcp` (every server the caller may use, tools named `<server>__<tool>`) and `/mcp/<server>` (one server, original tool names).
- Signs users in with OIDC. AI clients get a token from the IdP with PKCE; the hub validates issuer, audience, signature and expiry, and never forwards that token to a server.
- Decides access only from IdP groups: `mcp-<server>-read`, `-write`, `-destructive`, and `mcp-admin` for portal administrators. A server without a matching group is invisible to the user. The hub never stores group assignments.
- Classifies every tool as read, write or destructive from its MCP annotations; an administrator can override the class. `tools/list` is filtered and `tools/call` is checked again.
- Stores per-user credentials in OpenBao, not in Postgres: a personal access token the user pastes in the portal, or an OAuth 2.0 connection (authorization code with PKCE, refreshed by the hub). A server can also sit behind an intermediary such as Kong that wants its own client-credentials token.
- Keeps a call log (user, server, tool, class, status, duration, SHA-256 of the arguments) and an admin log, in Postgres and as JSON lines on stdout.
- Refuses outbound connections to loopback, link-local, metadata and its own networks unless you allow them.
- Runs as `app`, `postgres`, `openbao`, a one-shot `init` and, with the `idp` profile, `keycloak` and a one-shot `keycloak-schema`, with one published port. Installs offline from a bundle.

## What it does not do

- It does not manage users or groups. Those live in your IdP.
- It does not register OAuth clients dynamically, and it does not revoke user tokens at the authorization server on disconnect.
- It does not proxy resources and prompts through `/mcp`, only tools; use `/mcp/<server>` for the rest.
- It does not run MCP servers. It relays to servers you already have.
- Database migrations only go forward. To return to an older version you restore a backup; see [docs/operations.md](docs/operations.md).

## Quick start

You need Docker with Compose v2 and the source tree. The development stack includes Keycloak with a development realm and a sample MCP server, and binds to `https://127.0.0.1:9443`:

```
git clone https://github.com/aiwcorpo/mcp-hub.git && cd mcp-hub
make up
```

Get tokens for hub-admin (administrator) and hub-reader (group `mcp-sample-read`), register the server, store hub-reader's token for it, and call a tool as hub-reader:

```
B=https://127.0.0.1:9443
tok() { curl -sk -d grant_type=password -d client_id=mcp-hub-cli -d username=$1 -d password=$1-dev-password \
  $B/auth/realms/mcp-hub/protocol/openid-connect/token | jq -r .access_token; }

ADMIN=$(tok hub-admin)
curl -sk -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"id":"sample","displayName":"Sample","url":"http://sample:8080/mcp","credentialKind":"pat"}' $B/api/v1/servers

READER=$(tok hub-reader)
curl -sk -X PUT -H "Authorization: Bearer $READER" -H 'Content-Type: application/json' \
  -d '{"token":"sample-dev-pat"}' $B/api/v1/servers/sample/credential

H=(-H "Authorization: Bearer $READER" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')
SID=$(curl -sk "${H[@]}" -D - -o /dev/null $B/mcp/sample \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}' \
  | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}' | tr -d '\r')
curl -sk "${H[@]}" -H "Mcp-Session-Id: $SID" $B/mcp/sample -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
curl -sk "${H[@]}" -H "Mcp-Session-Id: $SID" $B/mcp/sample -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
curl -sk "${H[@]}" -H "Mcp-Session-Id: $SID" $B/mcp/sample \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"greet","arguments":{"name":"Ada"}}}'
```

The last call answers `hello, Ada`. The commands are bash; the array in `H` does not work in plain `sh`. `sample-dev-pat` is the only token the sample server accepts. The first token request right after `make up` can fail while Keycloak warms up; repeat it. For a browser, open `https://127.0.0.1:9443/` and sign in as hub-admin. Every secret in the development stack is a development value.

The sample server, the `intermediary` stub and the development realm are described in [CONTRIBUTING.md](CONTRIBUTING.md#development-stack); how to contribute is in [CONTRIBUTING.md](CONTRIBUTING.md). A production install, online or offline, is in [docs/install.md](docs/install.md).

## Connecting an AI client

Point the client at `https://<your host>/mcp` for every server the user may use, or `https://<your host>/mcp/<server>` for one. The client discovers the IdP from `/.well-known/oauth-protected-resource` and signs the user in with PKCE; any `http://localhost` or `http://127.0.0.1` port is accepted as redirect. The portal page "Endpoint and clients" shows these snippets with your real address.

Claude Code:

```
claude mcp add --transport http hub https://<your host>/mcp
```

Claude Desktop: Settings > Connectors > Add custom connector, paste the address.

Cursor, in the `mcpServers` section of the client configuration:

```
{ "mcpServers": { "hub": { "url": "https://<your host>/mcp" } } }
```

VS Code, in `.vscode/mcp.json`:

```
{ "servers": { "hub": { "type": "http", "url": "https://<your host>/mcp" } } }
```

A user needs a group such as `mcp-<server>-read` at the IdP to see a server, and, for a server with per-user credentials, a token stored in the portal under "My connections".

## Documentation

| Page | Content |
| --- | --- |
| [docs/install.md](docs/install.md) | online and offline install, first start, TLS certificate, private CA |
| [docs/identity.md](docs/identity.md) | bundled Keycloak, external OIDC IdP, Active Directory, first portal admin, groups |
| [docs/configuration.md](docs/configuration.md) | every environment variable |
| [docs/operations.md](docs/operations.md) | backup, restore, upgrade |
| [docs/architecture.md](docs/architecture.md) | components, networks, the two request flows |
| [docs/design.md](docs/design.md) | design decisions and the reasons |
| [docs/behavior.md](docs/behavior.md) | what each part does, in detail |
| [api/openapi.yaml](api/openapi.yaml) | REST API |
| [CONTRIBUTING.md](CONTRIBUTING.md) | make targets, development stack, tests, rules for pull requests |

## License

Apache-2.0, see [LICENSE](LICENSE).
