# Everything the app needs, and nothing outside the mcp-hub/ mount.
path "mcp-hub/data/*" {
  capabilities = ["create", "read", "update", "delete"]
}

path "mcp-hub/metadata/*" {
  capabilities = ["read", "list", "delete"]
}

path "mcp-hub/delete/*" {
  capabilities = ["update"]
}

path "mcp-hub/undelete/*" {
  capabilities = ["update"]
}

path "mcp-hub/destroy/*" {
  capabilities = ["update"]
}
