#!/bin/sh
set -eu
: "${CREDENTIALS_DIRECTORY:?systemd LoadCredential required}"
CONTROL_PLANE_API_KEY=$(cat "$CREDENTIALS_DIRECTORY/tunnel-api-key")
[ -n "$CONTROL_PLANE_API_KEY" ]
export CONTROL_PLANE_API_KEY
exec /usr/local/bin/tunnel-client run --profile tailscale-mcp-v2
