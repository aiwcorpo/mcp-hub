# Install

You need Docker with Compose v2 on a Linux or macOS host and one free TCP port (8443 by default). Decide the name under which users reach the hub, for example `mcp.corp.example`; it ends up in `MCP_HUB_PUBLIC_URL` and in the generated certificate.

The stack needs an identity provider to be useful. Without one, only the local bootstrap admin can sign in to the portal and `/mcp` answers 503. Either use your own OIDC IdP or the Keycloak of the `idp` profile; both are covered in [identity.md](identity.md), which also explains how to create the first portal administrator. Read it before the first start.

## Online, from a release image

Released versions are published as `ghcr.io/aiwcorpo/mcp-hub:<version>`, the first one as `0.0.1`. Check out the tag of the version you want, so that `compose.yaml` and `deploy/` match the image, and pull:

```
git clone https://github.com/aiwcorpo/mcp-hub.git mcp-hub && cd mcp-hub
git checkout v<version>
cp .env.example .env
```

Edit `.env`: set `MCP_HUB_VERSION=<version>` (the tag without the `v`), `MCP_HUB_PUBLIC_URL=https://mcp.corp.example` and, if the hub is also reached by IP address or other names, `MCP_HUB_TLS_HOSTS=10.0.0.5,mcp`. For the bundled Keycloak add the values listed in [identity.md](identity.md#the-bundled-keycloak-profile-idp). Then

```
docker compose pull
docker compose up -d --wait
docker compose logs init | grep password
```

With the bundled Keycloak, add `--profile idp` to the compose commands. To check the image before you run it, see [Verifying the images](#verifying-the-images).

## Online, built from source

This is the development path. Leave `MCP_HUB_VERSION` at `dev` and build the image from the checkout:

```
docker compose up -d --build --wait
docker compose logs init | grep password
```

The first build downloads Node, Go and Alpine images and takes a few minutes. With the bundled Keycloak, use `docker compose --profile idp up -d --build --wait`.

## The bootstrap password

The last command of either path prints the bootstrap password. It is shown once; the same password is kept in the `secrets` volume (`bootstrap-admin-password`). What it unlocks depends on the setup:

- With the `idp` profile it is the password of the `admin` user of the Keycloak `master` realm, which you use with `kcadm.sh` to create the first portal administrator.
- With your own IdP and no `idp` profile it is not used: the first administrator comes from a group at your IdP.
- Without an IdP it is the password of the portal's local `admin` user.
- With an IdP configured the local portal admin cannot sign in at all. See [identity.md](identity.md#first-portal-administrator).

## Offline, from a bundle

On a machine with internet access and Docker:

```
offline/build.sh -v 0.0.1 -a amd64
```

The result is `offline/dist/mcp-hub-offline-0.0.1-linux-amd64.tar.gz` and `offline/dist/SHA256SUMS`. The app image is cross-compiled for the target architecture and the Postgres, OpenBao and Keycloak images are pulled for it, so the bundle can be built on an arm64 machine for an amd64 host. It holds one `docker save` file per image in `images/`, `compose.yaml`, `.env.example` with `PULL_POLICY=never`, `deploy/`, `scripts/`, `load-images.sh`, checksums, `THIRD-PARTY.md`, and a `README.md` with the install steps for the offline host, which [offline/INSTALL.md](../offline/INSTALL.md) renders. The script needs Docker 28.0 or newer with buildx (`docker save --platform` needs Engine API 1.48), `go` and `jq`, and refuses the version `dev`.

Release 0.0.1 has no prebuilt bundle. Build one from a checkout of the tag `v0.0.1` with the command above; the script of that tag needs Docker 28.1 or newer, because it checks the saved platform with `docker image inspect --platform` (Engine API 1.49).

On the target machine:

```
tar -xzf mcp-hub-offline-0.0.1-linux-amd64.tar.gz && cd mcp-hub-offline-0.0.1-linux-amd64
./load-images.sh                  # checks the checksums, then docker load
```

Then follow `README.md` of the bundle. Nothing is pulled and nothing is built. A changed or damaged file stops `load-images.sh` before anything is loaded.

## Verifying the images

Every release image is signed with cosign (keyless) and carries an SPDX SBOM attestation and a build provenance attestation. Replace `<version>` with the tag without the `v`:

```
cosign verify ghcr.io/aiwcorpo/mcp-hub:<version> \
  --certificate-identity-regexp '^https://github.com/aiwcorpo/mcp-hub/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify oci://ghcr.io/aiwcorpo/mcp-hub:<version> -R aiwcorpo/mcp-hub
```

## First start

Open `MCP_HUB_PUBLIC_URL` in a browser. The certificate is self-signed unless you supply one (below), so the browser warns.

Without an IdP configured only the bootstrap admin can sign in (user `admin`, the password from the log), and `/mcp` answers 503. That is enough to look around, not to use the hub.

To connect an IdP, set `MCP_HUB_OIDC_ISSUER`, `MCP_HUB_OIDC_CLIENT_ID` and `MCP_HUB_OIDC_CLIENT_SECRET` in `.env` and run `docker compose up -d`. From then on the bootstrap admin cannot sign in to the portal; the first administrator must come from the IdP. The client setup, the group names and the steps are in [identity.md](identity.md).

## Your own TLS certificate

Copy `tls.crt` (the chain) and `tls.key` into the `secrets` volume over the generated ones and restart the app:

```
scripts/install-file.sh certs/tls.crt tls.crt 640
scripts/install-file.sh certs/tls.key tls.key 640
docker compose restart app
```

The script uses the image of the `init` service, so it works without network access. Pass `-p <project>` when the stack runs under another project name. The mode is `640` or `644`.

## Private CA

Servers, token endpoints or an IdP with certificates from a private CA: copy the CA bundle into the same volume and point `MCP_HUB_EXTRA_CA_FILE` at it in `.env`. The bundle is added to the system roots, not used instead of them. The app does not start when the file holds no certificate. The Keycloak of the `idp` profile trusts the same bundle for LDAPS and for brokered identity providers.

```
scripts/install-file.sh certs/corp-ca.crt extra-ca.crt 644
echo MCP_HUB_EXTRA_CA_FILE=/secrets/extra-ca.crt >> .env
docker compose up -d
```

With the `idp` profile, recreate Keycloak as well: `docker compose --profile idp up -d --wait --force-recreate app keycloak`.

## Behind a reverse proxy

Set `MCP_HUB_BIND=127.0.0.1` in `.env` to publish the app port on the loopback interface only, and let the proxy talk TLS to it. The app terminates TLS itself; there is no plain HTTP listener.

## Next

- [identity.md](identity.md): sign-in, the first administrator, groups.
- [configuration.md](configuration.md): every variable.
- [operations.md](operations.md): backup, restore, upgrade.
