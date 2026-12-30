#!/bin/sh
# Builds the offline bundle on a machine with internet access.
#
#   offline/build.sh -v version [-a amd64|arm64] [-o directory] [-i image@sha256:digest]
#
# -v  version, also the tag of the mcp-hub image (required; "dev" is refused)
# -a  architecture of the target host (default: amd64)
# -o  where to write the bundle (default: offline/dist)
# -i  published app image, by digest. It is pulled for the target platform and
#     saved instead of building from source, so the bundle carries the image
#     that was signed and attested in the registry. The repository must be the
#     one compose.yaml names.
#
# Without -i the app image is cross-compiled for the target. The third-party
# images are pulled for the target platform and saved with docker save
# --platform. The plain tags of the third-party images on this machine are
# repointed to the pinned digests.
#
# compose.yaml pins the third-party images as tag@sha256:digest. The pull checks
# the digest, but a saved digest reference loads back without a name, so the
# images are saved under the plain tag and the bundle copy of compose.yaml has
# the digests removed. The tar files are covered by SHA256SUMS instead.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/lib.sh"

version=
arch=amd64
out=$root/offline/dist
app_ref=
while getopts v:a:o:i: opt; do
  case $opt in
    v) version=$OPTARG ;;
    a) arch=$OPTARG ;;
    o) out=$OPTARG ;;
    i) app_ref=$OPTARG ;;
    *) die "usage: build.sh -v version [-a amd64|arm64] [-o directory] [-i image@sha256:digest]" ;;
  esac
done
[ -n "$version" ] || die "-v version is required"
[ "$version" != dev ] || die "dev is the tag of local builds; give a release version"
case $version in *[!A-Za-z0-9._-]*) die "version may hold letters, digits, dot, dash and underscore only" ;; esac
case $arch in amd64 | arm64) ;; *) die "architecture must be amd64 or arm64" ;; esac
platform=linux/$arch

need docker
need go
need jq
need tar
# docker save --platform needs Engine API 1.48 (Docker 28.0).
api=$(docker version --format '{{.Server.APIVersion}}') || die "cannot reach the Docker daemon"
case $api in
  1.[0-9] | 1.[0-3][0-9] | 1.4[0-7]) die "Docker Engine API $api is too old: docker save --platform needs 1.48 (Docker 28.0) or newer" ;;
esac
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$root"

name=mcp-hub-offline-$version-linux-$arch
bundle=$out/$name
rm -rf "$bundle" "$out/$name.tar.gz"
mkdir -p "$bundle/images" "$bundle/scripts" "$bundle/deploy"

# Prints os/architecture of the one image in a docker save archive. It reads
# the archive instead of docker image inspect --platform, which needs API 1.49
# (Docker 28.1) and so is missing on the 28.0 of the release runners. The keys
# are read with jq because some images carry an "architecture" label too.
saved_platform() {
  config=$(tar -xOf "$1" manifest.json | jq -er 'if length == 1 then .[0].Config else error("not one image") end') || return 1
  tar -xOf "$1" "$config" | jq -er '.os + "/" + .architecture'
}

# Image names come from compose.yaml so the bundle cannot drift from it.
image_of() {
  sed -n "s|^    image: \($1[^ ]*\)\$|\1|p" compose.yaml | sort -u
}
postgres_pin=$(image_of 'postgres:')
openbao_pin=$(image_of 'openbao/openbao:')
keycloak_pin=$(image_of 'quay.io/keycloak/keycloak:')
[ -n "$postgres_pin" ] && [ -n "$openbao_pin" ] && [ -n "$keycloak_pin" ] ||
  die "cannot read image names from compose.yaml"
for pin in "$postgres_pin" "$openbao_pin" "$keycloak_pin"; do
  [ "$(printf '%s\n' "$pin" | wc -l)" -eq 1 ] || die "compose.yaml has more than one pin of one image: $pin"
done
for pin in $postgres_pin $openbao_pin $keycloak_pin; do
  case $pin in *:*@sha256:????????????????????????????????????????????????????????????????) ;; *) die "$pin is not pinned as tag@sha256:digest" ;; esac
done
postgres_image=${postgres_pin%@*}
openbao_image=${openbao_pin%@*}
keycloak_image=${keycloak_pin%@*}

app_repo=$(sed -n 's|^    image: \(ghcr.io/[^:]*\):[$]{MCP_HUB_VERSION.*|\1|p' compose.yaml | sort -u)
[ -n "$app_repo" ] && [ "$(printf '%s\n' "$app_repo" | wc -l)" -eq 1 ] || die "cannot read the app image repository from compose.yaml"
app_image=$app_repo:$version
if [ -n "$app_ref" ]; then
  case $app_ref in
    "$app_repo"@sha256:????????????????????????????????????????????????????????????????) ;;
    *) die "-i must be $app_repo@sha256:digest" ;;
  esac
  echo "pulling $app_ref for $platform"
  docker pull -q --platform "$platform" "$app_ref" >/dev/null
  docker tag "$app_ref" "$app_image"
else
  echo "building $app_image for $platform"
  docker buildx build --platform "$platform" --target mcp-hub --build-arg "VERSION=$version" -t "$app_image" --load .
fi

for pin in $postgres_pin $openbao_pin $keycloak_pin; do
  echo "pulling $pin for $platform"
  docker pull -q --platform "$platform" "$pin" >/dev/null
  docker tag "$pin" "${pin%@*}"
done

for img in $app_image $postgres_image $openbao_image $keycloak_image; do
  file=$(printf '%s' "$img" | tr '/:' '__').tar
  echo "saving images/$file"
  docker save --platform "$platform" -o "$bundle/images/$file" "$img"
  got=$(saved_platform "$bundle/images/$file") || die "cannot read the platform of $img from images/$file"
  [ "$got" = "$platform" ] || die "$img is $got, not $platform"
done
chmod 644 "$bundle"/images/*.tar
(cd "$bundle/images" && sha256_make ./*.tar | sed 's| \./| |') >"$bundle/images/SHA256SUMS"

sed 's|@sha256:[0-9a-f]\{64\}||' compose.yaml >"$bundle/compose.yaml"
cp LICENSE "$bundle/"
{
  sed "s/^MCP_HUB_VERSION=.*/MCP_HUB_VERSION=$version/" .env.example
  printf '\n# The bundle carries every image; never pull.\nPULL_POLICY=never\n'
} >"$bundle/.env.example"
cp -R deploy/openbao deploy/keycloak "$bundle/deploy/"
cp scripts/lib.sh scripts/backup.sh scripts/restore.sh scripts/bao-policy.sh scripts/install-file.sh "$bundle/scripts/"
cp offline/load-images.sh "$bundle/"

for img in $app_image $postgres_image $openbao_image $keycloak_image; do
  printf '| `%s` | `images/%s.tar` |\n' "$img" "$(printf '%s' "$img" | tr '/:' '__')"
done >"$bundle/.images-table"
sed -e "s|@VERSION@|$version|g" -e "s|@PLATFORM@|$platform|g" offline/INSTALL.md |
  awk -v table="$bundle/.images-table" '/^@IMAGES@$/ { while ((getline l < table) > 0) print l; next } { print }' \
  >"$bundle/README.md"
rm "$bundle/.images-table"

{
  sed -e "s|@POSTGRES@|$postgres_image|" -e "s|@OPENBAO@|$openbao_image|" -e "s|@KEYCLOAK@|$keycloak_image|" \
    offline/THIRD-PARTY.md
  echo
  echo "## Go modules compiled into mcp-hub"
  echo
  echo "| Module | Version | License file starts with |"
  echo "| --- | --- | --- |"
  go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/mcp-hub |
    sort -u | while read -r mod ver dir; do
      lic=$(ls "$dir" 2>/dev/null | grep -iE '^(licen[cs]e|copying)' | head -1)
      first=$( [ -n "$lic" ] && grep -m1 -v '^[[:space:]]*$' "$dir/$lic" | tr -d '|' | sed 's/^[[:space:]]*//' | cut -c1-70)
      echo "| $mod | $ver | ${first:-not found} |"
    done
  echo
  echo "The npm packages bundled into the portal are listed by the app itself at"
  echo "\`<MCP_HUB_PUBLIC_URL>/3rdpartylicenses.txt\`."
} >"$bundle/THIRD-PARTY.md"

(cd "$bundle" && find . -type f ! -name SHA256SUMS ! -path './images/*' | sed 's|^\./||' | sort |
  xargs sh -c '. ./scripts/lib.sh; sha256_make "$@"' sh >SHA256SUMS)

tar -C "$out" -czf "$out/$name.tar.gz" "$name"
(cd "$out" && sha256_make ./*.tar.gz | sed 's| \./| |' >SHA256SUMS)
echo "bundle:  $bundle"
echo "archive: $out/$name.tar.gz"
echo "sums:    $out/SHA256SUMS"
