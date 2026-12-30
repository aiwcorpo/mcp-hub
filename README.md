# mcp-hub

[![CI](https://github.com/aiwcorpo/mcp-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/aiwcorpo/mcp-hub/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/aiwcorpo/mcp-hub)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/aiwcorpo/mcp-hub/badge)](https://scorecard.dev/viewer/?uri=github.com/aiwcorpo/mcp-hub)

**Give Claude Code, Cursor and VS Code access to company tools without sharing one admin token.**

mcp-hub is a self-hosted MCP gateway: one endpoint in front of all your MCP servers. Every user signs in with your SSO, works with their own credentials, and sees only the tools their groups allow.

![Call log in the portal: erin may call the destructive tool wipe, the same call by hub-reader is refused](docs/images/call-log.png)

- **One address instead of a list of servers.** An administrator adds a server by URL in the portal; users add one MCP endpoint to their client.
- **Your identity provider decides.** Groups such as `mcp-jira-read` or `mcp-jira-destructive` grant a server and a class of its tools. A server without a matching group is invisible.
- **Read, write and destructive are different rights.** The class comes from the MCP annotations of a tool, and an administrator can override it. A tool without annotations counts as destructive.
- **Credentials belong to the user.** Personal tokens and OAuth connections are stored per user in OpenBao, so the system behind a server sees the real person, not a shared account.
- **Every call is logged**, refused ones included: who, which server, which tool, with what result. Arguments are kept only as a SHA-256.
- **Runs without internet access.** Docker Compose with one published port, and an offline bundle.

![Tool classes in the portal: each tool with its annotations, the proposed class and the class set by the administrator](docs/images/tool-classes.png)

## Try it

You need Docker with Compose v2, `make`, `curl` and `jq`. The development stack brings its own Keycloak, test users and a sample MCP server, and listens only on `127.0.0.1:9443`:

```
git clone https://github.com/aiwcorpo/mcp-hub.git && cd mcp-hub
make up
./scripts/quickstart.sh
```

The first build takes a few minutes, depending on your connection. The script registers the sample server and then acts as hub-reader, who has only the group `mcp-sample-read`:

```
hub-reader lists the tools:
  greet
hub-reader calls greet (read):
  {"message":"hello, Ada"}
hub-reader calls wipe (destructive):
  Tool "wipe" of server sample is destructive and needs the destructive role. Your role is read.
```

Then open `https://127.0.0.1:9443/`, accept the self-signed certificate and sign in as `hub-admin` with the password `hub-admin-dev-password` to see the call log and the tool classes. The other test users are in [CONTRIBUTING.md](CONTRIBUTING.md#development-stack). `make down` stops the stack. Every secret in it is a development value.

No version has been released yet, so there is no image to pull; build from source until 0.1.0. A production install is in [docs/install.md](docs/install.md).

## How it works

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

### In detail

- Aggregates any MCP server that speaks Streamable HTTP. An administrator adds it by URL in the portal; nothing is listed in configuration files.
- Serves `/mcp` (every server the caller may use, tools named `<server>__<tool>`) and `/mcp/<server>` (one server, original tool names).
- Signs users in with OIDC. AI clients get a token from the IdP with PKCE; the hub validates issuer, audience, signature and expiry, and never forwards that token to a server.
- Decides access only from IdP groups: `mcp-<server>-read`, `-write`, `-destructive`, and `mcp-admin` for portal administrators. A server without a matching group is invisible to the user. The hub never stores group assignments.
- Classifies every tool as read, write or destructive from its MCP annotations; an administrator can override the class. `tools/list` is filtered and `tools/call` is checked again.
- Stores per-user credentials in OpenBao, not in Postgres: a personal access token the user pastes in the portal, or an OAuth 2.0 connection (authorization code with PKCE, refreshed by the hub). A server can also sit behind an intermediary such as Kong that wants its own client-credentials token.
- Keeps a call log (user, server, tool, class, status, duration, SHA-256 of the arguments) and an admin log, in Postgres and as JSON lines on stdout.
- Refuses outbound connections to loopback, link-local, metadata and its own networks unless you allow them.
- Runs as `app`, `postgres`, `openbao`, a one-shot `init` and, with the `idp` profile, `keycloak` and a one-shot `keycloak-schema`, with one published port. Installs offline from a bundle.

### Limits

- It does not manage users or groups. Those live in your IdP.
- It does not register OAuth clients dynamically, and it does not revoke user tokens at the authorization server on disconnect.
- It does not proxy resources and prompts through `/mcp`, only tools; use `/mcp/<server>` for the rest.
- It does not run MCP servers. It relays to servers you already have.
- Database migrations only go forward. To return to an older version you restore a backup; see [docs/operations.md](docs/operations.md).

## Is it the right gateway for you?

It fits a team that already has an identity provider, has several MCP servers reachable over HTTP, and wants to know who called what.

Look elsewhere if you

- want to start local stdio servers: mcp-hub connects only to servers that speak Streamable HTTP and does not run any,
- need approvals, one-time codes for destructive tools or policies written in Cedar: that is [mcp-platform](https://github.com/aiwcorpo/mcp-platform), the larger project of the same authors,
- use MCP alone on one computer: a gateway with an IdP is more than you need.

## Connecting an AI client

Point the client at `https://<your host>/mcp` for every server the user may use, or `https://<your host>/mcp/<server>` for one. The client finds the IdP through `/.well-known/oauth-protected-resource` and signs the user in with PKCE. It needs the id of the public client registered for AI clients at the IdP, because the hub does not register clients dynamically. The bundled Keycloak names it `mcp-hub-cli`; for your own IdP see [docs/identity.md](docs/identity.md).

Claude Code:

```
claude mcp add --transport http --client-id mcp-hub-cli hub https://<your host>/mcp
claude mcp login hub
```

VS Code, in `.vscode/mcp.json`:

```
{ "servers": { "hub": { "type": "http", "url": "https://<your host>/mcp", "oauth": { "clientId": "mcp-hub-cli" } } } }
```

Cursor, in `mcp.json`:

```
{ "mcpServers": { "hub": { "url": "https://<your host>/mcp", "auth": { "CLIENT_ID": "mcp-hub-cli" } } } }
```

The bundled realm accepts redirects to `http://localhost` and `http://127.0.0.1` on any port. A client that uses another redirect address needs it added to `mcp-hub-cli` in Keycloak, for example Cursor on the web (`https://www.cursor.com/agents/mcp/oauth/callback`).

Claude Desktop connects to custom connectors [from Anthropic's cloud](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp), not from the user's computer. It works only if the hub is reachable from the internet on port 443 and the IdP client allows the redirect `https://claude.ai/api/mcp/auth_callback`.

A user needs a group such as `mcp-<server>-read` at the IdP to see a server, and, for a server with per-user credentials, a token stored in the portal under "My connections".

## Contributing

Bug reports, questions and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the make targets, the development stack and the rules for pull requests; every commit needs a `Signed-off-by` line. Report security problems privately, as described in [SECURITY.md](SECURITY.md).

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
