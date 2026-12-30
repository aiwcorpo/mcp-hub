# Operations

## Backup and restore

Three things make a backup, and `scripts/backup.sh` takes all of them while the stack runs:

- `pg_dump` of the database (servers, tool classes, logs, references to secrets; with the idp profile also the Keycloak schema),
- a Raft snapshot of OpenBao (the secrets of users and servers),
- the `secrets` volume (seal key, AppRole credentials, certificate).

```
scripts/backup.sh -o /var/backups/mcp-hub
```

It writes `mcp-hub-backup-<UTC time>/` with `mcp-hub.pgdump`, `openbao.snap`, `secrets.tar` and `SHA256SUMS`, mode 0600. The scripts act on the stack of the current directory, as `docker compose` does; `-p <project>` selects another project name, and `COMPOSE_PROFILES=idp` must be set when you use the profile, or restore does not start Keycloak again.

Loss of the seal key file (`bao-seal.key`) means loss of every secret in OpenBao: OpenBao cannot be unsealed without it, and the snapshot is of no use. The backup directory holds the key together with the snapshot, which is all it takes to read every stored secret. Store it as you store the secrets themselves, on another machine than the volumes.

Restore, on the same or a clean machine (images loaded with `load-images.sh` for an offline bundle, or built with `docker compose build` from a source tree; no stack started yet):

```
scripts/restore.sh -y /var/backups/mcp-hub/mcp-hub-backup-20261223T181524Z
```

The script verifies `SHA256SUMS`, writes the `secrets` volume, loads the database, restores the Raft snapshot into OpenBao and starts the stack. `-y` is required because it replaces the current data. Run it instead of the first `docker compose up`, so that `init` does not generate new secrets; `init` keeps files that exist. After a restore the portal shows the servers and users still have their tokens. Pending OAuth connect attempts are kept in memory and are lost.

A backup is worth what its last restore test was worth. Try one on a spare machine after the first week.

## Upgrade

1. Run `scripts/backup.sh`.
2. Online, release images: `git fetch --tags && git checkout v<new version>`, set `MCP_HUB_VERSION=<new version>` in `.env`, then `docker compose pull` and `docker compose up -d --wait`. Online, built from source: `git pull`, keep `MCP_HUB_VERSION=dev`, then `docker compose up -d --build --wait`. Offline: unpack the new bundle in a new directory, copy the old `.env` into it, run `./load-images.sh`, then set `MCP_HUB_VERSION` in the copied `.env` to the version of the new bundle (`grep MCP_HUB_VERSION .env.example`), otherwise compose starts the old image again. Run `docker compose up -d --wait` from the new directory. The project name is fixed to `mcp-hub` in `compose.yaml`, so the new directory uses the volumes of the old one. With the idp profile add `--profile idp` to every compose command.
3. The app applies database migrations when it starts. They only go forward: to return to the old version, restore the backup of step 1 with the old images.
4. If the release changed a file in `deploy/openbao/policies/mcp-hub-app.hcl`, apply it with `scripts/bao-policy.sh`. OpenBao self-initialization runs only on the first start of an empty store, so a policy file changed later is not picked up by itself. The script logs in with the admin AppRole created at initialization; the admin policy itself cannot be changed that way, and a release that needs it says so in its notes.
5. `docker compose logs app` should show the migration and `docker compose ps` all services healthy. A new `postgres` or `openbao` image tag in `compose.yaml` is a data upgrade by the image itself; read its release notes, and note that a Postgres major version needs a dump and restore rather than a plain image change.

Secrets stored by a build older than the credential binding ([behavior.md](behavior.md)) have no binding and are refused: users connect their PAT or OAuth account again, and administrators save each server that has an intermediary or an OAuth client secret once more with the secret. A server with user OAuth also needs the new per-server redirect URI (`<MCP_HUB_PUBLIC_URL>/oauth/callback/<server id>`) registered at its authorization server before users connect again.

The image tag is `MCP_HUB_VERSION` in `.env`. Keycloak, if used, is upgraded by changing its tag the same way; it migrates its schema on start. The realm file is imported only on the first start of Keycloak, so changes to it in a new release are applied with `kcadm.sh` ([identity.md](identity.md)); the release notes say which.

## Health and logs

The app answers `/healthz` and `/readyz` on its TLS port; compose probes `/healthz`; `/readyz` also checks OpenBao. Every call and every administrator change is written to stdout as one JSON line (`docker compose logs app`) and kept in Postgres for `MCP_HUB_LOG_RETENTION_DAYS` days (90 by default). The same entries are in the call log page of the portal for administrators.
