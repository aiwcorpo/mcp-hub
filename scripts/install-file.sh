#!/bin/sh
# Copies a file from the host into the secrets volume, for example the TLS
# certificate of the site or a private CA bundle. Uses the image of the init
# service, so it works without network access.
#
#   scripts/install-file.sh [-p project] <file> <name in the volume> <mode>
#
#   scripts/install-file.sh certs/site.crt tls.crt 640
#   scripts/install-file.sh certs/site.key tls.key 640
#   scripts/install-file.sh certs/corp-ca.crt extra-ca.crt 644
#
# Files are owned by root with the group of the app, so 640 is readable by the
# app only and 644 by every container, which a CA bundle for Keycloak needs.
set -eu

. "$(dirname "$0")/lib.sh"

if [ "${1:-}" = "-p" ]; then
  [ $# -ge 2 ] || die "-p needs a project name"
  COMPOSE_PROJECT_NAME=$2
  export COMPOSE_PROJECT_NAME
  shift 2
fi
[ $# -eq 3 ] || die "usage: install-file.sh [-p project] <file> <name in the volume> <mode>"
src=$1 name=$2 mode=$3
[ -f "$src" ] || die "no such file: $src"
case $name in */* | .* | "") die "the name must be a plain file name: $name" ;; esac
case $mode in 640 | 644) ;; *) die "mode must be 640 or 644" ;; esac

need docker
abs=$(cd "$(dirname "$src")" && pwd)/$(basename "$src")
docker compose run --rm --no-deps -T --entrypoint sh -v "$abs:/in/file:ro" init -c \
  "cp /in/file '/secrets/$name' && chown 0:10001 '/secrets/$name' && chmod $mode '/secrets/$name'"
echo "installed /secrets/$name"
