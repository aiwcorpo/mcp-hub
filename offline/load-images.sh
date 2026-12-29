#!/bin/sh
# Verifies the bundle against its checksums and loads the images into Docker.
# Nothing is pulled from the network.
set -eu

cd "$(dirname "$0")"
. ./scripts/lib.sh

need docker
sha256_check SHA256SUMS >/dev/null || die "checksum mismatch in the bundle files; the bundle is damaged or was changed"
(cd images && sha256_check SHA256SUMS) || die "checksum mismatch in images/; the bundle is damaged or was changed"
for file in images/*.tar; do
  docker load -i "$file"
done
echo "images loaded; next: cp .env.example .env (see README.md)"
