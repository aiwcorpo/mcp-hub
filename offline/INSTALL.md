# mcp-hub @VERSION@, offline bundle (@PLATFORM@)

Everything needed to run mcp-hub on a Linux host without registry access: the images, the Compose file, the realm of the
bundled Keycloak and the maintenance scripts. Nothing is pulled from the network (`PULL_POLICY=never` in `.env.example`).

| Image | File |
| --- | --- |
@IMAGES@

## Requirements

- Linux @PLATFORM@ with Docker Engine and the Compose plugin (`docker compose version`).
- A DNS name for the host, and a TLS certificate with its key for that name (PEM; the certificate file holds the chain).
- Inbound 443 (or the port in `MCP_HUB_PORT`). Outbound from the host: the IdP or directory Keycloak signs in through, and the
  MCP servers or the AI gateway in front of them.

## Install

1. Download `SHA256SUMS` and `mcp-hub-@VERSION@.intoto.jsonl` next to the archive, and on a connected machine save the
   Sigstore trusted root with `gh attestation trusted-root >trusted_root.jsonl`. Check the archive, unpack it and load
   the images:
   ```bash
   sha256sum -c --ignore-missing SHA256SUMS
   gh attestation verify mcp-hub-offline-@VERSION@-linux-*.tar.gz -R aiwcorpo/mcp-hub \
     --bundle mcp-hub-@VERSION@.intoto.jsonl --custom-trusted-root trusted_root.jsonl
   tar xzf mcp-hub-offline-@VERSION@-linux-*.tar.gz
   cd mcp-hub-offline-@VERSION@-linux-*/
   ./load-images.sh
   ```
2. Create `.env` and set at least these values:
   ```bash
   cp .env.example .env
   ```
   ```
   MCP_HUB_PUBLIC_URL=https://<host>
   MCP_HUB_TLS_HOSTS=<host>
   MCP_HUB_PORT=443
   MCP_HUB_KEYCLOAK_REALM=mcp-hub
   MCP_HUB_OIDC_ISSUER=https://<host>/auth/realms/mcp-hub
   MCP_HUB_OIDC_DISCOVERY_URL=http://keycloak:8080/auth/realms/mcp-hub
   MCP_HUB_IDP_PROXY_URL=http://keycloak:8080
   MCP_HUB_OIDC_CLIENT_ID=mcp-hub-portal
   MCP_HUB_OIDC_CLIENT_SECRET=<output of: openssl rand -hex 32>
   MCP_HUB_OIDC_AUDIENCE=mcp-hub
   ```
   These are the defaults. Changing the realm name or the identity provider alias later changes the broker endpoint
   `https://<host>/auth/realms/<realm>/broker/<alias>/endpoint` registered at your IdP. Keycloak reads the realm name, the
   client id and the client secret only on its first start.
3. Start the stack. The first start creates the secrets volume and a self-signed certificate:
   ```bash
   docker compose --profile idp up -d --wait
   docker compose logs init | grep -i password
   ```
   The password is that of the user `admin` of the Keycloak `master` realm, which `kcadm.sh` needs below. It is printed once.
   The portal has no local sign-in while an IdP is configured, which is the case here (`MCP_HUB_OIDC_ISSUER` is set). The
   first portal administrator is created in step 5.
4. Install your certificate, and the CA bundle when the IdP, the directory or the MCP servers use a private CA, then restart:
   ```bash
   scripts/install-file.sh <path>/tls.crt tls.crt 640
   scripts/install-file.sh <path>/tls.key tls.key 640
   scripts/install-file.sh <path>/ca-bundle.crt extra-ca.crt 644     # only with a private CA
   echo MCP_HUB_EXTRA_CA_FILE=/secrets/extra-ca.crt >> .env           # only with a private CA
   docker compose --profile idp up -d --wait --force-recreate app keycloak
   ```
   The CA bundle is trusted by the app (MCP servers, token endpoints) and by Keycloak (LDAPS, brokered IdPs).
5. Create the first portal administrator with `kcadm.sh` (next section: log in to `kcadm.sh`, then either add a local user to
   the group `mcp-admin` under "Local users", or map `mcp-admin` from your IdP or AD). Then open `https://<host>/` and sign in
   as that user. The Keycloak admin console is not reachable through the app on purpose.

Every later `docker compose` command runs in this directory with `--profile idp`, or set `COMPOSE_PROFILES=idp` in `.env`.

## Configure sign-in

The realm starts with no users and only the group `mcp-admin`. Until you add a member to it (local user, brokered IdP or AD),
nobody can sign in to the portal. Log in with `kcadm.sh` once per Keycloak container:

```bash
docker compose exec keycloak bash -c '/opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:8080/auth \
  --realm master --user admin --password "$(cat /secrets/bootstrap-admin-password)"'
kc() { docker compose exec -T keycloak /opt/keycloak/bin/kcadm.sh "$@"; }
R=mcp-hub    # MCP_HUB_KEYCLOAK_REALM
```

Groups decide what a user may do: `mcp-admin` administers the hub; `mcp-<server>-read`, `-write` and `-destructive` give a
role on one server (the portal shows the three group names when you add a server). The realm has `mcp-admin`; create the others:

```bash
for g in mcp-jira-read mcp-jira-write mcp-jira-destructive; do kc create groups -r $R -s name=$g; done
```

### An external OIDC IdP (identity brokering)

```bash
kc create identity-provider/instances -r $R -f - <<'JSON'
{ "alias": "idm", "displayName": "Corporate login", "providerId": "oidc", "enabled": true, "trustEmail": true,
  "firstBrokerLoginFlowAlias": "first broker login",
  "config": { "issuer": "<issuer of the IdP>",
    "authorizationUrl": "<issuer>/protocol/openid-connect/auth", "tokenUrl": "<issuer>/protocol/openid-connect/token",
    "userInfoUrl": "<issuer>/protocol/openid-connect/userinfo", "jwksUrl": "<issuer>/protocol/openid-connect/certs",
    "logoutUrl": "<issuer>/protocol/openid-connect/logout", "useJwksUrl": "true", "validateSignature": "true",
    "clientId": "<client id at the IdP>", "clientSecret": "<client secret at the IdP>",
    "clientAuthMethod": "client_secret_post", "defaultScope": "openid profile email",
    "pkceEnabled": "true", "pkceMethod": "S256", "syncMode": "FORCE" } }
JSON
```

The endpoint paths above are those of a Keycloak-based IdP; take the real ones from `<issuer>/.well-known/openid-configuration`.
Register `https://<host>/auth/realms/<realm>/broker/idm/endpoint` as the redirect URI at the IdP. Then map each group that the
IdP sends in its `groups` claim to the group of the same name, on every login:

```bash
for g in mcp-admin mcp-jira-read mcp-jira-write; do
  kc create identity-provider/instances/idm/mappers -r $R -f - <<JSON
{ "name": "$g", "identityProviderAlias": "idm", "identityProviderMapper": "oidc-advanced-group-idp-mapper",
  "config": { "syncMode": "FORCE", "group": "/$g", "are.claim.values.regex": "false",
              "claims": "[{\"key\":\"groups\",\"value\":\"$g\"}]" } }
JSON
done
```

### Active Directory over LDAPS

```bash
kc create components -r $R -f - <<'JSON'
{ "name": "domain", "providerId": "ldap", "providerType": "org.keycloak.storage.UserStorageProvider",
  "config": { "enabled": ["true"], "vendor": ["ad"], "editMode": ["READ_ONLY"], "importEnabled": ["true"],
    "connectionUrl": ["ldaps://<dc host>:636"], "authType": ["simple"],
    "bindDn": ["<DN of a read-only service account>"], "bindCredential": ["<its password>"],
    "usersDn": ["<OU with the users>"], "searchScope": ["2"],
    "usernameLDAPAttribute": ["sAMAccountName"], "rdnLDAPAttribute": ["cn"], "uuidLDAPAttribute": ["objectGUID"],
    "userObjectClasses": ["person, organizationalPerson, user"], "pagination": ["true"],
    "cachePolicy": ["NO_CACHE"], "fullSyncPeriod": ["-1"], "changedSyncPeriod": ["-1"] } }
JSON
LDAP=$(kc get components -r $R -q name=domain --fields id --format csv --noquotes)
kc create components -r $R -f - <<JSON
{ "name": "domain groups", "providerId": "group-ldap-mapper", "parentId": "$LDAP",
  "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
  "config": { "groups.dn": ["<OU with the mcp-* groups>"], "group.name.ldap.attribute": ["cn"],
    "group.object.classes": ["group"], "preserve.group.inheritance": ["false"], "membership.ldap.attribute": ["member"],
    "membership.attribute.type": ["DN"], "membership.user.ldap.attribute": ["sAMAccountName"], "mode": ["READ_ONLY"],
    "user.roles.retrieve.strategy": ["LOAD_GROUPS_BY_MEMBER_ATTRIBUTE"], "groups.path": ["/"] } }
JSON
```

`NO_CACHE` makes a group change in AD reach the next token. `parentId` of the first component is filled in by Keycloak.

### Local users, without an IdP (also the first administrator)

```bash
kc create users -r $R -s username=<user> -s enabled=true -s email=<email> -s firstName=<first-name> -s lastName=<last-name>
kc set-password -r $R --username <user> --new-password '<password>'
U=$(kc get users -r $R -q username=<user> --fields id --format csv --noquotes)
G=$(kc get groups -r $R -q search=mcp-admin --fields id --format csv --noquotes)
kc update users/$U/groups/$G -r $R -s realm=$R -s userId=$U -s groupId=$G -n
```

## Add servers

Members of `mcp-admin` open "MCP servers" in the portal and press "Add server" (id, display name, URL, credential kind,
optional intermediary). After saving, the server page shows the groups `mcp-<id>-read`, `-write` and `-destructive` and a
"Run test" button that runs the connection step by step; the tools it finds appear with their proposed class. Create the groups at the IdP and map them to users as above; without them nobody can use the server.

## AI clients

Claude Code and other MCP clients connect to `https://<host>/mcp/<server>` (one server) or `https://<host>/mcp` (all servers
the user may use) and sign in through the public client `mcp-hub-cli` with PKCE; any `http://localhost` port is accepted.

## Backup, restore, upgrade

- Backup: `scripts/backup.sh` writes the database, an OpenBao snapshot and the secrets volume to one directory. Keep it off
  the host. Without the secrets volume the stored credentials cannot be decrypted.
- Restore on a clean host: load the images of the same version and copy `.env`, then run `scripts/restore.sh -y <backup
  directory>` instead of the first `docker compose up`, so that `init` does not generate new secrets.
- Upgrade:
  1. Run `scripts/backup.sh` and keep the result off the host.
  2. Unpack the new bundle in a new directory and copy the old `.env` into it. The project name is fixed to `mcp-hub`, so the
     new directory uses the volumes of the old one.
  3. Run `./load-images.sh`, then set `MCP_HUB_VERSION` in the copied `.env` to the version of the new bundle
     (`grep MCP_HUB_VERSION .env.example`), otherwise compose starts the old image again.
  4. Run `docker compose --profile idp up -d --wait`. The app migrates its database on start; migrations only go forward, so
     going back means restoring the backup of step 1 with the old images.
  5. When the release notes say a file in `deploy/openbao/policies/` changed, run `scripts/bao-policy.sh`. The realm file is
     imported only on the first start of Keycloak; changes to it in a new version are described in the release notes and
     applied with `kcadm.sh`.
