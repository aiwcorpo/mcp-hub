#!/bin/sh
# Backs up a running mcp-hub stack: the Postgres database (pg_dump), an OpenBao
# Raft snapshot and the secrets volume. Run it on the Docker host.
#
#   scripts/backup.sh [-p project] [-o directory]
#
# The result is a new directory <directory>/mcp-hub-backup-<UTC time> with
# mcp-hub.pgdump, openbao.snap, secrets.tar and SHA256SUMS. The directory
# holds the OpenBao seal key together with the snapshot, which is everything
# needed to read every stored secret. Keep it as carefully as the secrets
# themselves.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"

out=.
while getopts p:o: opt; do
  case $opt in
    p) COMPOSE_PROJECT_NAME=$OPTARG; export COMPOSE_PROJECT_NAME ;;
    o) out=$OPTARG ;;
    *) die "usage: backup.sh [-p project] [-o directory]" ;;
  esac
done

need docker
umask 077

for svc in postgres openbao; do
  [ -n "$(docker compose ps -q --status running "$svc")" ] || die "service $svc is not running"
done

dest="$out/mcp-hub-backup-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$dest"

echo "postgres: pg_dump"
docker compose exec -T postgres pg_dump -U mcp_hub -d mcp_hub --format=custom >"$dest/mcp-hub.pgdump"

echo "openbao: raft snapshot"
bao_as_admin '
  bao operator raft snapshot save /tmp/mcp-hub.snap >/dev/null
  cat /tmp/mcp-hub.snap
  rm -f /tmp/mcp-hub.snap
' >"$dest/openbao.snap"

echo "secrets volume"
pg_container=$(docker compose ps -q postgres)
bao_container=$(docker compose ps -q openbao)
pg_image=$(docker inspect --format '{{.Image}}' "$pg_container")
docker run --rm --user 0 --volumes-from "$bao_container:ro" --entrypoint tar "$pg_image" \
  -C /openbao/secrets -cpf - . >"$dest/secrets.tar"

for f in mcp-hub.pgdump openbao.snap secrets.tar; do
  [ -s "$dest/$f" ] || die "$f is empty, backup is incomplete: $dest"
done
(cd "$dest" && sha256_make mcp-hub.pgdump openbao.snap secrets.tar >SHA256SUMS)

echo "backup written to $dest"
