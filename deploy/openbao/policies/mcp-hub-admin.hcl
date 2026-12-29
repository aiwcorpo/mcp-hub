# Held by operator scripts only (backup, restore, policy rollout on upgrade).
# The app never logs in with this role.
path "sys/policies/acl/mcp-hub-app" {
  capabilities = ["create", "read", "update"]
}

path "sys/policies/acl/mcp-hub-admin" {
  capabilities = ["read"]
}

path "sys/storage/raft/snapshot" {
  capabilities = ["read", "update"]
}

path "sys/storage/raft/snapshot-force" {
  capabilities = ["update"]
}
