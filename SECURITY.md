# Security policy

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Use the private vulnerability reporting of the repository: the
"Security" tab, "Report a vulnerability". Include the version or image tag, the component (the app, `init`, the compose
files, the realm in `deploy/keycloak`), the configuration involved, and steps or a request that show the problem. Do not
attach real secrets, tokens or backups.

Targets, not guarantees: an acknowledgement within 5 working days, an assessment within 14 days, and a fix or a
mitigation for a confirmed problem as a new release. Reporters are credited in the release notes unless they ask not to
be. The project has no bug bounty.

## What counts

- A caller who sees or calls a server, or a tool of a class, that the groups in the token do not grant, on `/mcp`,
  `/mcp/<server>` or the REST API.
- A response, log line, call log or admin log entry that carries the value of a credential, a token of a user, an
  intermediary secret or the token of an AI client; or a token of an AI client that is forwarded to an MCP server.
- A secret of a user or a server that ends up in Postgres instead of OpenBao.
- A way around the outbound address control: a connection to loopback, link-local, metadata or the app's own networks
  that `MCP_HUB_UPSTREAM_ALLOW` does not allow, including through redirects or DNS answers.
- A state-changing request to the portal API accepted without the CSRF token or from another origin, an OAuth connect
  state used twice or by another user, or a session usable after logout.
- A file written by `init`, `scripts/backup.sh` or `scripts/restore.sh` with a mode that lets another user of the host read
  a secret.
- The bootstrap admin signing in, or calling `/mcp`, after an IdP is configured.

## Scope

In scope: the hub (`cmd`, `internal`, `api`, `web`), `compose.yaml`, `Dockerfile`, `scripts/`, the offline bundle
builder in `offline/`, and the production realm `deploy/keycloak/mcp-hub-realm.json`.

Out of scope:

- Vulnerabilities in upstream images (Postgres, OpenBao, Keycloak) and in the MCP servers an administrator registers.
  Report those to their projects. A hub configuration that makes such a flaw reachable is in scope.
- The development stack: `compose.dev.yaml`, `deploy/keycloak-dev`, and the sample server, intermediary and OAuth stubs
  in `e2e/`. Every value there is a development value.
- Findings that need `MCP_HUB_ALLOW_PLAIN_HTTP_UPSTREAM=true`, which is a test switch and shows a warning in the portal.
- Loss of `bao-seal.key` or of the `secrets` volume. [docs/operations.md](docs/operations.md#backup-and-restore) says what that means for stored secrets.

## Supported versions

The latest minor release receives fixes. Published versions are immutable; a fix ships as a new release.

## Verifying releases

Release images are signed with cosign (keyless) and carry build provenance and one SPDX SBOM per platform as
attestations. Replace `<version>` with a release version without the `v`.

```sh
cosign verify ghcr.io/aiwcorpo/mcp-hub:<version> \
  --certificate-identity-regexp '^https://github.com/aiwcorpo/mcp-hub/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/aiwcorpo/mcp-hub:<version> -R aiwcorpo/mcp-hub
```

The offline bundles hold the image that was signed in the registry. The files of a release (bundles, SBOMs and
`SHA256SUMS`) have build provenance attestations:

```sh
gh attestation verify mcp-hub-offline-<version>-linux-amd64.tar.gz -R aiwcorpo/mcp-hub
```

The same attestation is attached to the release as `mcp-hub-<version>.intoto.jsonl` (a Sigstore bundle in JSON Lines),
so a host without access to the GitHub API can check the files. It is not listed in `SHA256SUMS`, because it attests that
file. Fetch the Sigstore trusted root once on a connected machine and copy it along with the release files:

```sh
gh attestation trusted-root >trusted_root.jsonl
gh attestation verify mcp-hub-offline-<version>-linux-amd64.tar.gz -R aiwcorpo/mcp-hub \
  --bundle mcp-hub-<version>.intoto.jsonl --custom-trusted-root trusted_root.jsonl
```

0.0.1 has no such file for its release files.

The `SHA256SUMS` inside a bundle only detects corruption, because it travels in the same archive as the files it covers.
