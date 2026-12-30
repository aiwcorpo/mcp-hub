# Configuration

Everything is read from environment variables. `compose.yaml` takes most of them from `.env` (start from `.env.example`) and sets the file and address variables itself.

## mcp-hub serve

Defined in `internal/config/config.go`. A variable that is required and missing, or malformed, stops the app at start with a message naming it.

| Variable | Default | Meaning |
| --- | --- | --- |
| `MCP_HUB_PUBLIC_URL` | | public https origin without a path; required when an IdP is set |
| `MCP_HUB_LISTEN` | `:8443` | listen address inside the container |
| `MCP_HUB_TLS_CERT`, `MCP_HUB_TLS_KEY` | | certificate and key; required; compose points them at the `secrets` volume |
| `MCP_HUB_OIDC_ISSUER` | | issuer of the IdP, exactly as `issuer` in its discovery document, including a trailing slash if it has one; empty starts the app without one |
| `MCP_HUB_OIDC_CLIENT_ID`, `MCP_HUB_OIDC_CLIENT_SECRET` | | confidential client of the portal; required with an issuer |
| `MCP_HUB_OIDC_AUDIENCE` | client id | expected `aud` of tokens of AI clients |
| `MCP_HUB_OIDC_PUBLIC_CLIENT_ID` | `mcp-hub-cli` | public client of AI clients at the IdP; the portal puts it into the client snippets |
| `MCP_HUB_OIDC_DISCOVERY_URL` | | where to fetch the discovery document when the issuer is not reachable from the app; its `issuer` must still equal `MCP_HUB_OIDC_ISSUER` |
| `MCP_HUB_IDP_PROXY_URL` | | forwards `/auth/` to the bundled Keycloak, for example `http://keycloak:8080` |
| `MCP_HUB_GROUPS_CLAIM` | `groups` | claim with group names |
| `MCP_HUB_GROUP_PREFIX` | `mcp-` | prefix of every group the app reads |
| `MCP_HUB_DATABASE_URL` | | Postgres URL; required |
| `MCP_HUB_DATABASE_PASSWORD_FILE` | | file with the password, used when the URL has none |
| `MCP_HUB_BAO_ADDR` | | OpenBao address; required |
| `MCP_HUB_BAO_ROLE_ID_FILE`, `MCP_HUB_BAO_SECRET_ID_FILE` | | AppRole of the app; required |
| `MCP_HUB_BAO_MOUNT` | `mcp-hub` | KV v2 mount |
| `MCP_HUB_BOOTSTRAP_ADMIN_PASSWORD_FILE` | `/secrets/bootstrap-admin-password` | password of the local portal admin, which can sign in only while no IdP is configured |
| `MCP_HUB_ALLOW_PLAIN_HTTP_UPSTREAM` | `false` | test only: allows `http` servers and servers without credentials; the portal shows a warning |
| `MCP_HUB_UPSTREAM_ALLOW` | | comma separated host names, addresses and CIDR networks that servers and token endpoints may have in loopback, link-local or the networks of the app; metadata, unspecified, multicast and broadcast addresses cannot be allowed |
| `MCP_HUB_EXTRA_CA_FILE` | | PEM file with private CAs trusted in addition to the system roots, for servers, token endpoints and the IdP; the app does not start when it holds no certificate |
| `MCP_HUB_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `MCP_HUB_LOG_RETENTION_DAYS` | `90` | retention of the call log and the admin log, a positive integer |

`MCP_HUB_PUBLIC_URL` must be an https origin such as `https://mcp.corp.example`, with no path. With `MCP_HUB_OIDC_ISSUER` set, the client id, the client secret and `MCP_HUB_PUBLIC_URL` are required.

## mcp-hub init

Set in `compose.yaml`; you normally do not touch them.

| Variable | Default | Meaning |
| --- | --- | --- |
| `MCP_HUB_SECRETS_DIR` | `/secrets` | where the generated files are written |
| `MCP_HUB_INIT_GID` | unset (no ownership change); compose sets `10001` | base group of the generated files |
| `MCP_HUB_INIT_TLS_HOSTS` | | extra names and addresses for the generated certificate; compose fills it from `MCP_HUB_TLS_HOSTS` |
| `MCP_HUB_PUBLIC_URL` | | its host goes into the generated certificate |
| `MCP_HUB_TLS_CERT`, `MCP_HUB_TLS_KEY` | `tls.crt`, `tls.key` in the secrets directory | where the certificate is generated; a pair outside the secrets directory is never generated |

## compose.yaml only

| Variable | Default | Meaning |
| --- | --- | --- |
| `MCP_HUB_PORT` | `8443` | published host port |
| `MCP_HUB_BIND` | `0.0.0.0` | published address; use `127.0.0.1` behind a reverse proxy on the same host |
| `MCP_HUB_VERSION` | `dev` | tag of the `mcp-hub` image |
| `MCP_HUB_TLS_HOSTS` | | extra names and addresses for the generated certificate, comma separated |
| `MCP_HUB_KEYCLOAK_REALM` | `mcp-hub` | realm the bundled Keycloak imports on its first start, and so the path `/auth/realms/<name>/` |
| `PULL_POLICY` | `missing` | image pull policy of every service; the offline bundle sets `never` |

With `MCP_HUB_KEYCLOAK_REALM` and the client id, changing them after the first start has no effect on the imported realm. The values for the `idp` profile are in [identity.md](identity.md).

## Tests

`MCP_HUB_TEST_DATABASE_URL` (Postgres; the tables are truncated) and `MCP_HUB_TEST_BAO_ADDR` with `MCP_HUB_TEST_BAO_TOKEN` (an OpenBao in dev mode) enable the integration tests. They are skipped when unset. See [CONTRIBUTING.md](../CONTRIBUTING.md).
