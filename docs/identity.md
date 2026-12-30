# Identity and access

Access is defined only in the IdP. The hub reads groups from a claim of the token (`MCP_HUB_GROUPS_CLAIM`, default `groups`), never stores which user is in which group and never creates groups.

| Group | Grants |
| --- | --- |
| `mcp-admin` | administration of the portal: add and edit servers, tool classes, logs |
| `mcp-<server>-read` | sees the server and its read tools, resources and prompts |
| `mcp-<server>-write` | read, plus write tools |
| `mcp-<server>-destructive` | read, write, plus destructive tools |

The prefix `mcp-` is `MCP_HUB_GROUP_PREFIX`. A user with no group for a server does not see it. `<server>` is the id given when the server is added (lower case letters, digits and dashes, 2 to 31 characters, starting with a letter or digit, fixed after creation).

The hub needs two clients at the IdP:

- A confidential client for the portal, with the redirect URI `<MCP_HUB_PUBLIC_URL>/auth/callback`, PKCE S256, and the groups claim (`MCP_HUB_GROUPS_CLAIM`, `groups` by default) in its tokens. Its id and secret are `MCP_HUB_OIDC_CLIENT_ID` and `MCP_HUB_OIDC_CLIENT_SECRET`.
- A public client with PKCE for AI clients, with redirect URIs `http://localhost:*` and `http://127.0.0.1:*`, the same groups claim and an audience mapper that puts `MCP_HUB_OIDC_AUDIENCE` into `aud`. The bundled realm names it `mcp-hub-cli`. With your own IdP, set its client id in `MCP_HUB_OIDC_PUBLIC_CLIENT_ID`, so that the portal shows it in the client snippets.

The bundled Keycloak creates both for you. With your own IdP you create them yourself.

## The bundled Keycloak (profile idp)

`docker compose --profile idp up -d` adds Keycloak. It serves under `/auth` of the app, so the IdP needs no port or name of its own, and keeps its data in the `keycloak` schema of the same Postgres. It imports the realm from `deploy/keycloak/mcp-hub-realm.json` on first start, and only then: changes to the realm file or to the variables below after that have no effect on the existing realm.

The realm is named by `MCP_HUB_KEYCLOAK_REALM` (default `mcp-hub`). It contains:

- the group `mcp-admin`,
- the confidential client named by `MCP_HUB_OIDC_CLIENT_ID` (`mcp-hub-portal` by default), with the secret from `MCP_HUB_OIDC_CLIENT_SECRET`,
- the public client `mcp-hub-cli` with PKCE and an audience mapper for `mcp-hub`,
- no users. The password grant of `mcp-hub-cli` is off.

Set these in `.env` before the first start:

```
MCP_HUB_PUBLIC_URL=https://mcp.corp.example
MCP_HUB_KEYCLOAK_REALM=mcp-hub
MCP_HUB_OIDC_ISSUER=https://mcp.corp.example/auth/realms/mcp-hub
MCP_HUB_OIDC_DISCOVERY_URL=http://keycloak:8080/auth/realms/mcp-hub
MCP_HUB_IDP_PROXY_URL=http://keycloak:8080
MCP_HUB_OIDC_CLIENT_ID=mcp-hub-portal
MCP_HUB_OIDC_CLIENT_SECRET=<output of: openssl rand -hex 32>
MCP_HUB_OIDC_AUDIENCE=mcp-hub
```

The Keycloak container refuses to start when `MCP_HUB_PUBLIC_URL` or `MCP_HUB_OIDC_CLIENT_SECRET` is empty. Changing the realm name or the identity provider alias later changes the broker endpoint `https://<host>/auth/realms/<realm>/broker/<alias>/endpoint` that is registered at an external IdP. Keycloak reads the realm name, the client id and the client secret only on its first start. The bundled realm names its administrator group `mcp-admin` literally, so a changed `MCP_HUB_GROUP_PREFIX` does not match it.

Start it and read the bootstrap password:

```
docker compose --profile idp up -d --build --wait
docker compose logs init | grep -i password
```

Every later `docker compose` command needs `--profile idp`, or set `COMPOSE_PROFILES=idp` in `.env`.

The Keycloak admin console under `/auth/admin` is not reachable through the app on purpose. Administer the realm with `kcadm.sh` as below.

## First portal administrator

With an IdP configured (`MCP_HUB_OIDC_ISSUER` set, which is always the case with the `idp` profile) the local bootstrap admin of the portal cannot sign in: the portal offers local sign-in only when no IdP is configured. What you do next depends on the IdP.

**Your own OIDC IdP, no `idp` profile.** There is no Keycloak and no `kcadm.sh` step, and the bootstrap password is not used. At your IdP, put the first administrator in the group `<MCP_HUB_GROUP_PREFIX>admin` (`mcp-admin` by default) and make sure the group reaches the claim `MCP_HUB_GROUPS_CLAIM` in the tokens of the portal client. Then open `MCP_HUB_PUBLIC_URL` and sign in as that user.

**Bundled Keycloak, profile `idp`.** The bootstrap password is the password of the user `admin` of the Keycloak `master` realm, which `kcadm.sh` needs. The realm itself starts with no users and only the group `mcp-admin`. So after the first start:

1. Log in to Keycloak with `kcadm.sh` as the master admin (next section).
2. Create the first portal administrator in one of two ways:
   - a local realm user in the group `mcp-admin` (see [Local users](#local-users)), or
   - the `mcp-admin` group of your IdP or of Active Directory, mapped into the realm ([external IdP](#an-external-oidc-idp), [Active Directory](#active-directory-over-ldaps)); then that person signs in with their usual account.
3. Open `MCP_HUB_PUBLIC_URL` and sign in as that user.

Only members of `mcp-admin` see the "Add server" button on the "MCP servers" page and the call log.

## Logging in to kcadm

Once per Keycloak container:

```
docker compose exec keycloak bash -c '/opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:8080/auth \
  --realm master --user admin --password "$(cat /secrets/bootstrap-admin-password)"'
kc() { docker compose exec -T keycloak /opt/keycloak/bin/kcadm.sh "$@"; }
R=mcp-hub    # MCP_HUB_KEYCLOAK_REALM
```

Add `--profile idp` to the `docker compose` commands unless `COMPOSE_PROFILES` is set. The commands below use the `kc` function and `R`.

## Groups per server

When an administrator adds a server, the portal shows its three group names with a copy button. Create them in the IdP and map or assign them to users. In the bundled Keycloak:

```
for g in mcp-jira-read mcp-jira-write mcp-jira-destructive; do kc create groups -r $R -s name=$g; done
```

Being in `mcp-admin` gives no role on any server: an administrator who wants to call a server needs its group like everybody else. The realm has `mcp-admin` already.

## Local users

For sites without a directory, or for the first administrator:

```
kc create users -r $R -s username=<user> -s enabled=true -s email=<email> -s firstName=<first-name> -s lastName=<last-name>
kc set-password -r $R --username <user> --new-password '<password>'
U=$(kc get users -r $R -q username=<user> --fields id --format csv --noquotes)
G=$(kc get groups -r $R -q search=mcp-admin --fields id --format csv --noquotes)
kc update users/$U/groups/$G -r $R -s realm=$R -s userId=$U -s groupId=$G -n
```

Keycloak requires the email and both names. A user created without them gets an "Update Account Information" form at the first sign-in.

To grant a server role, repeat the last two lines with the group of that server.

## An external OIDC IdP

Identity brokering: users sign in at your IdP, Keycloak maps their groups into the realm. Create the provider (`idm` is an alias of your choice; it is part of the broker address):

```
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

The endpoint paths are those of a Keycloak-based IdP; take the real ones from `<issuer>/.well-known/openid-configuration`. Register `https://<host>/auth/realms/<realm>/broker/idm/endpoint` as the redirect URI at the IdP. Then map each group that the IdP sends in its `groups` claim to the group of the same name, on every login:

```
for g in mcp-admin mcp-jira-read mcp-jira-write; do
  kc create identity-provider/instances/idm/mappers -r $R -f - <<JSON
{ "name": "$g", "identityProviderAlias": "idm", "identityProviderMapper": "oidc-advanced-group-idp-mapper",
  "config": { "syncMode": "FORCE", "group": "/$g", "are.claim.values.regex": "false",
              "claims": "[{\"key\":\"groups\",\"value\":\"$g\"}]" } }
JSON
done
```

A private CA of the IdP goes into `MCP_HUB_EXTRA_CA_FILE` ([install.md](install.md#private-ca)).

If you run no bundled Keycloak, point the hub at your IdP directly: set `MCP_HUB_OIDC_ISSUER`, the client id and secret of the portal client, and `MCP_HUB_OIDC_AUDIENCE`, create the two clients described at the top of this page there, and add `mcp-admin` and the per-server groups to its `groups` claim. Leave `MCP_HUB_IDP_PROXY_URL` and `MCP_HUB_OIDC_DISCOVERY_URL` empty unless the issuer is not reachable from the app.

## Active Directory over LDAPS

```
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

`NO_CACHE` makes a group change in AD reach the next token. `parentId` of the first component is filled in by Keycloak. Create the groups `mcp-admin` and `mcp-<server>-...` in the directory under the OU given as `groups.dn`; a member of `mcp-admin` there is a portal administrator. The CA that signed the domain controller certificate goes into `MCP_HUB_EXTRA_CA_FILE`; the bundled Keycloak trusts it for LDAPS.

## Adding servers

Members of `mcp-admin` open "MCP servers" in the portal and press "Add server". The form takes an id, a display name, the Streamable HTTP URL, the credential kind (PAT or OAuth) and, optionally, an intermediary. The form only saves. After saving, the server page shows the three group names to create and a "Run test" button that runs the connection step by step; the tools it finds appear with their proposed class for the administrator to correct. Without `mcp-<id>-read`, `-write` or `-destructive` in the IdP and mapped to users, nobody can use the new server. For a server with user OAuth, register at its authorization server the redirect URI that the server page shows, `<MCP_HUB_PUBLIC_URL>/oauth/callback/<server id>`: it is different for every server, so each server needs its own registration. Discovery always stores the issuer from the metadata of the authorization server, and sets the RFC 9207 flag only when the metadata announces `authorization_response_iss_parameter_supported`; the hub then requires `iss` in every response. The flag needs an issuer to compare with, so a server that has the flag but no issuer refuses every response. An administrator can also enter the issuer by hand; discovery does not overwrite one that is set in the form. See [behavior.md](behavior.md) for the details of classes and credentials.
