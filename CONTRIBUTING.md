# Contributing

Read [docs/design.md](docs/design.md) first; it holds the decisions and the reasons. A change that contradicts it needs the design changed in the same pull request.

## Setup

Go 1.26 and, for the portal, Node 24. Docker only for the live stack.

```
make test    # go test ./... (no Docker) and the portal unit tests
make lint    # gofmt -l and go vet; both must be clean
make up      # development stack, app on https://127.0.0.1:9443
make e2e     # live scenarios against that stack
make down    # stop the development stack, keep its volumes
make web     # build the portal into the embed directory
```

Tests that need Postgres or OpenBao read `MCP_HUB_TEST_DATABASE_URL` and `MCP_HUB_TEST_BAO_ADDR` with `MCP_HUB_TEST_BAO_TOKEN`, and skip when they are unset.

## Rules

- The REST API is defined by `api/openapi.yaml`. Change the spec first, then the handlers, then regenerate the portal client (`npm run generate:api` in `web/`, which needs Java 17 or newer).
- Migrations in `internal/store/migrations` only go forward; never edit one that has been released.
- Check a library with `go list -m -versions` and read its source before using an API; do not add a web framework.
- English in code, comments, docs and commit messages. A comment says why, not what.
- Secrets never go to Postgres, logs or the environment of a container when a file will do. Every value in `compose.dev.yaml` and the development realm is a development value and must stay that way.
- Docs describe what was run. If you change an install or backup step, run it against the development stack.

## Development stack

`make up` starts the project `mcp-hub-dev` with the `idp` profile and `compose.dev.yaml`, the app on `https://127.0.0.1:9443`. The sample MCP server and the intermediary stub run in it. `make down` stops the stack and keeps the volumes. `scripts/quickstart.sh` registers the sample server and calls it as hub-reader, once allowed and once refused; `MCP_HUB_BASE` points it at another address.

The certificate is self-signed, so use `curl -k`. Every secret in `compose.dev.yaml` and in `deploy/keycloak-dev/mcp-hub-realm.json` is a development value. `npm start` in `web/` serves the portal on port 18731 and proxies `/api`, `/auth` and `/oauth` to the development stack; `make web` builds it into the embed directory.

The `intermediary` service stubs a gateway (Kong, for instance) in front of the sample server: `POST /oauth/token` with client `hub-dev` and secret `hub-dev-client-secret`, and `/mcp`, which accepts only tokens it issued. Register it with `"url":"http://intermediary:8080/mcp"` and `"intermediary":{"tokenUrl":"http://intermediary:8080/oauth/token","clientId":"hub-dev","clientSecret":"hub-dev-client-secret"}`. Both stubs live in the network of the app, which the outbound address control refuses unless `MCP_HUB_UPSTREAM_ALLOW=sample,intermediary` is set; `compose.dev.yaml` sets it. The sample server expects `SAMPLE_REQUIRE_TOKEN` as a bearer token in `Authorization`; with `SAMPLE_TOKEN_HEADER=X-MCP-Credential` it expects the bare token in that header instead, which is where the hub puts a user's PAT when an intermediary replaces `Authorization` with its own token.

Realm users of the development stack:

| User | Groups |
| --- | --- |
| hub-admin | `mcp-admin` |
| hub-reader | `mcp-sample-read` |
| hub-writer | `mcp-sample-write` |
| erin | `mcp-sample-destructive` |
| hub-nogroup | `finance` (no group that grants a server, so no access) |

Keycloak imports the realm only when it does not exist yet, and keeps it in the Postgres volume. After `deploy/keycloak-dev/mcp-hub-realm.json` changes, drop the volumes with `docker compose -p mcp-hub-dev --profile idp -f compose.yaml -f compose.dev.yaml down -v` before `make up`; otherwise the stack keeps the old users and `make e2e` fails with `invalid_grant`.

The portal is in English and Polish. Texts are marked with Angular i18n; after changing one, run `npm run i18n:extract` in `web/`, add the Polish text to `src/locale/messages.pl.xlf`, and check both with `npm run i18n:check`.

## Reporting bugs

Open an issue with the bug report template. Give the version (`mcp-hub version` or the image tag), how the stack was
installed (online, offline bundle, development stack), what you did, what you expected and what happened, plus the relevant
lines of `docker compose logs app` with tokens and passwords removed. Questions go to GitHub Discussions.

A security problem is not a bug report. Follow [SECURITY.md](SECURITY.md) and use private vulnerability reporting.

## Commits

Subject in English, imperative, up to 72 characters, for example `Refuse redirects to another origin in the OAuth client`.
The body says what changed and why, not how the work went. Tests go in the same commit as the code they cover.

Every commit needs a `Signed-off-by` line, which certifies the [Developer Certificate of Origin](https://developercertificate.org/).
There is no CLA. Add the line with `git commit -s`:

```
Signed-off-by: <name> <email>
```

The name and address must be the ones in your git configuration. To add the line to commits you already made, run
`git rebase --signoff origin/main` and push again.

## Pull requests

One change per pull request, with tests for new behavior. Fill in the pull request template: what changed and why, and how
you checked it. `make test` and `make lint` must pass, and so must the CI jobs, which are stricter: golangci-lint with `.golangci.yml`, `go test -race`, govulncheck and `npm run i18n:check` (see `.github/workflows/ci.yml`). Contributions are licensed under Apache-2.0 (see [LICENSE](LICENSE)).
Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
