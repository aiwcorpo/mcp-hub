#!/usr/bin/env bash
# Shows the access model on the development stack (`make up`): registers the sample server as hub-admin, then lists and
# calls its tools as hub-reader, who has only the group mcp-sample-read. Development passwords only.
set -euo pipefail

B=${MCP_HUB_BASE:-https://127.0.0.1:9443}
command -v jq >/dev/null || { echo "quickstart: jq is required" >&2; exit 1; }

token() {
  curl -sk -d grant_type=password -d client_id=mcp-hub-cli -d "username=$1" -d "password=$1-dev-password" \
    "$B/auth/realms/mcp-hub/protocol/openid-connect/token" | jq -r '.access_token // empty' 2>/dev/null || true
}

# Keycloak answers a little later than its health check, so the first token is retried for up to two minutes.
echo "Waiting for the identity provider at $B ..."
admin=
for _ in $(seq 60); do
  admin=$(token hub-admin)
  [ -n "$admin" ] && break
  sleep 2
done
[ -n "$admin" ] || { echo "quickstart: no token from $B; is the stack up (make up)?" >&2; exit 1; }
reader=$(token hub-reader)

api() { # method path token body
  local code
  code=$(curl -sk -o /dev/null -w '%{http_code}' -X "$1" -H "Authorization: Bearer $3" -H 'Content-Type: application/json' \
    -d "$4" "$B/api/v1$2")
  case $code in
    2??) ;;
    409) echo "  already registered" ;;
    *) echo "quickstart: $1 $2 answered $code" >&2; exit 1 ;;
  esac
}

echo "hub-admin registers the server \"sample\""
api POST /servers "$admin" '{"id":"sample","displayName":"Sample","url":"http://sample:8080/mcp","credentialKind":"pat"}'
echo "hub-reader stores a personal token for it"
api PUT /servers/sample/credential "$reader" '{"token":"sample-dev-pat"}'

headers=(-H "Authorization: Bearer $reader" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')
sid=$(curl -sk "${headers[@]}" -D - -o /dev/null "$B/mcp/sample" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"quickstart","version":"0"}}}' \
  | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}' | tr -d '\r')
[ -n "$sid" ] || { echo "quickstart: the hub opened no MCP session" >&2; exit 1; }

rpc() { # body; prints the JSON message of a plain or an SSE answer
  curl -sk "${headers[@]}" -H "Mcp-Session-Id: $sid" "$B/mcp/sample" -d "$1" | sed -n 's/^data: *//; /^{/p'
}

rpc '{"jsonrpc":"2.0","method":"notifications/initialized"}'
echo "hub-reader lists the tools:"
rpc '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | jq -r '.result.tools[] | "  " + .name'
echo "hub-reader calls greet (read):"
rpc '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"greet","arguments":{"name":"Ada"}}}' \
  | jq -r '"  " + (.result.content[0].text // .error.message)'
echo "hub-reader calls wipe (destructive):"
rpc '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"wipe","arguments":{"item":"report"}}}' \
  | jq -r '"  " + (.result.content[0].text // .error.message)'
echo "Both calls are in the call log: $B/calls (hub-admin / hub-admin-dev-password)"
