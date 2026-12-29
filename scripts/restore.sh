#!/bin/sh
# Restores a backup made by backup.sh into the stack of the current directory.
# It replaces the database, the OpenBao data and the secrets volume.
#
#   scripts/restore.sh [-p project] -y <backup directory>
#
# On a clean machine, load the images first, then run this instead of the
# first "docker compose up": the init container must not generate new secrets.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"

yes=no
while getopts p:y opt; do
  case $opt in
    p) COMPOSE_PROJECT_NAME=$OPTARG; export COMPOSE_PROJECT_NAME ;;
    y) yes=yes ;;
    *) die "usage: restore.sh [-p project] -y <backup directory>" ;;
  esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || die "usage: restore.sh [-p project] -y <backup directory>"
src=$1

need docker
[ "$yes" = yes ] || die "restore replaces the current data of the stack; pass -y to confirm"
for f in mcp-hub.pgdump openbao.snap secrets.tar SHA256SUMS; do
  [ -f "$src/$f" ] || die "$src/$f is missing"
done
(cd "$src" && sha256_check SHA256SUMS) || die "checksum mismatch in $src"
src=$(cd "$src" && pwd)

echo "stopping app and idp"
docker compose stop app keycloak >/dev/null 2>&1 || true

echo "secrets volume"
docker compose create init postgres openbao >/dev/null
init_container=$(docker compose ps -q -a init)
pg_image=$(docker inspect --format '{{.Image}}' "$(docker compose ps -q -a postgres)")
docker run --rm -i --user 0 --volumes-from "$init_container" --entrypoint tar "$pg_image" \
  -C /secrets -xpf - <"$src/secrets.tar"

echo "postgres"
docker compose up -d --wait postgres
# A fresh database, not --clean over the current one: objects created by a
# newer migration would survive --clean and break the next upgrade.
docker compose exec -T postgres psql -U mcp_hub -d postgres -v ON_ERROR_STOP=1 \
  -c 'DROP DATABASE IF EXISTS mcp_hub WITH (FORCE)' \
  -c 'CREATE DATABASE mcp_hub OWNER mcp_hub'
docker compose exec -T postgres pg_restore -U mcp_hub -d mcp_hub \
  --no-owner --single-transaction --exit-on-error <"$src/mcp-hub.pgdump"

echo "openbao"
docker compose up -d --wait openbao
bao_as_admin '
  cat >/tmp/mcp-hub.snap
  bao operator raft snapshot restore -force /tmp/mcp-hub.snap
  rm -f /tmp/mcp-hub.snap
' <"$src/openbao.snap"

echo "starting the stack"
docker compose up -d --wait
echo "restore finished"
