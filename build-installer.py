#!/usr/bin/env python3
"""Rebuild single-file installer from an explicit source allowlist."""
import base64, gzip, hashlib, io, tarfile, textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FILES = (
    "LICENSE", "README.md", "docs/DEPLOYMENT.md", "docs/QUICKSTART.md",
    "approvals.py", "common.py", "deploy.py", "gateway.py", "gateway.example.json",
    "gateway.logrotate", "install-gateway.sh", "install-target.sh",
    "new-gateway-key.sh", "oauth.example.json", "oauth_support.py", "requirements.txt",
    "run-tunnel.sh", "sshd-match.example.conf", "tailscale-mcp-v2.service",
    "target-policy.example.json", "target.py", "workspace.py",
)
TEMPLATE = '#!/bin/bash\n# Tailscale MCP v2.2 self-contained fresh install wizard.\nset -euo pipefail\nif [[ ${1:-} == --help || ${1:-} == -h ]]; then\n  printf \'%s\\n\' \'sudo bash install.sh gateway  # on gateway\' \'sudo bash install.sh target   # on target VPS\' \'sudo bash install.sh connect  # back on gateway\'\n  exit 0\nfi\n[[ $(id -u) == 0 ]] || { echo \'Run with sudo.\' >&2; exit 1; }\n[[ -t 0 ]] || { echo \'Download the file, then run in an interactive terminal (not curl | bash).\' >&2; exit 1; }\n[[ $# -le 1 && ( $# == 0 || $1 =~ ^(gateway|target|connect)$ ) ]] || { echo \'Invalid stage.\' >&2; exit 2; }\ncommand -v tailscale >/dev/null || { echo \'Install Tailscale and join your tailnet first.\' >&2; exit 1; }\ncommand -v python3 >/dev/null || { echo \'Install Python 3.11+ first.\' >&2; exit 1; }\npython3 -c \'import sys; assert sys.version_info >= (3,11)\' || { echo \'Python 3.11+ required.\' >&2; exit 1; }\n[[ -f /etc/debian_version && -d /run/systemd/system ]] || { echo \'Debian/Ubuntu with active systemd required.\' >&2; exit 1; }\numask 077\ntmp=$(mktemp -d)\ntrap \'rm -rf -- "$tmp"\' EXIT\nbase64 -d > "$tmp/source.tgz" <<\'PAYLOAD\'\n__PAYLOAD__\nPAYLOAD\necho "__PAYLOAD_SHA__  $tmp/source.tgz" | sha256sum -c -\ntar -xzf "$tmp/source.tgz" -C "$tmp"\npython3 "$tmp/deploy.py" "$@"\n'
def build():
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", filename="", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in sorted(FILES):
                data = (ROOT / name).read_bytes()
                item = tarfile.TarInfo(name)
                item.size, item.mtime, item.uid, item.gid = len(data), 0, 0, 0
                item.mode = 0o755 if name.endswith(".sh") else 0o644
                archive.addfile(item, io.BytesIO(data))
    payload = buf.getvalue()
    code = TEMPLATE.replace("__PAYLOAD__", "\n".join(textwrap.wrap(base64.b64encode(payload).decode(), 76))).replace("__PAYLOAD_SHA__", hashlib.sha256(payload).hexdigest())
    dest = ROOT / "install.sh"
    dest.write_text(code, encoding="utf-8")
    dest.chmod(0o755)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    (ROOT / "SHA256SUMS").write_text(digest + "  install.sh\n", encoding="ascii")
    print(digest)

if __name__ == "__main__":
    build()
