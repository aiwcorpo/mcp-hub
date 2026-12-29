#!/bin/sh
# Writes the app policy from deploy/openbao/policies into a running OpenBao,
# through the admin AppRole. OpenBao self-initialization runs only on the
# first start, so a changed policy file is not applied on upgrade by itself.
#
#   scripts/bao-policy.sh [-p project]
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"

while getopts p: opt; do
  case $opt in
    p) COMPOSE_PROJECT_NAME=$OPTARG; export COMPOSE_PROJECT_NAME ;;
    *) die "usage: bao-policy.sh [-p project]" ;;
  esac
done

need docker
bao_as_admin 'bao policy write mcp-hub-app /openbao/policies/mcp-hub-app.hcl'
