# Sourced by backup.sh, restore.sh and bao-policy.sh. Not executable on its own.
# The stack is selected the way docker compose selects it: run from the
# directory of compose.yaml, or set COMPOSE_FILE, COMPOSE_PROFILES and
# COMPOSE_PROJECT_NAME. Scripts accept -p to set the project name.

die() {
  echo "error: $*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required"
}

sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$@"
  else
    shasum -a 256 -c "$@"
  fi
}

sha256_make() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

# Runs a shell snippet in the openbao container as the admin AppRole.
# The snippet sees BAO_TOKEN. The bao CLI reads role id and secret id from the
# files (@path), so they never appear in the argv of a process.
bao_as_admin() {
  docker compose exec -T openbao sh -c '
    set -e
    BAO_TOKEN=$(bao write -field=token auth/approle/login \
      role_id=@/openbao/secrets/bao-admin-role-id \
      secret_id=@/openbao/secrets/bao-admin-secret-id)
    export BAO_TOKEN
    '"$1"
}
