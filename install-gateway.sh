#!/bin/bash
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo "Run with sudo." >&2; exit 1; }
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
for path in /opt/tailscale-mcp-v2 /etc/tailscale-mcp-v2 /var/lib/mcp2-gateway; do
  [[ ! -e $path ]] || { echo "Existing path: $path. Stop; review existing installation." >&2; exit 1; }
done
! id mcp2-gateway >/dev/null 2>&1 || { echo "Existing account. Stop." >&2; exit 1; }
useradd --system --create-home --home-dir /var/lib/mcp2-gateway --shell /bin/bash mcp2-gateway
chmod 0700 /var/lib/mcp2-gateway
install -d -m 0755 -o root -g root /opt/tailscale-mcp-v2 /etc/tailscale-mcp-v2
install -d -m 0700 -o mcp2-gateway -g mcp2-gateway /var/lib/mcp2-gateway/.ssh /var/lib/mcp2-gateway/audit
install -m 0644 common.py gateway.py oauth_support.py requirements.txt /opt/tailscale-mcp-v2/
python3 -m venv /opt/tailscale-mcp-v2/venv
/opt/tailscale-mcp-v2/venv/bin/python -m pip install --requirement /opt/tailscale-mcp-v2/requirements.txt
install -m 0644 gateway.example.json oauth.example.json /etc/tailscale-mcp-v2/
install -m 0644 /dev/null /etc/tailscale-mcp-v2/known_hosts
install -m 0755 new-gateway-key.sh run-tunnel.sh /opt/tailscale-mcp-v2/
echo "Installed. Generate only the role keys you need, then make verified known_hosts and gateway.json."
