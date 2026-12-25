#!/bin/bash
# Execute on each target only. --local is explicit, after gateway install on the same host.
set -euo pipefail
local_mode=0
if [[ ${1:-} == --local ]]; then local_mode=1; shift; fi
[[ $(id -u) == 0 && $# == 3 ]] || { echo "Usage: sudo $0 [--local] GATEWAY_IP LEVEL ABSOLUTE_PUBLIC_KEY_PATH" >&2; exit 2; }
ip=$1; level=$2; pub=$3
[[ $level =~ ^[1-5]$ && $pub == /* ]] || { echo 'Invalid arguments.' >&2; exit 2; }
python3 - "$ip" "$local_mode" <<'PY2'
import ipaddress,sys
a=ipaddress.IPv4Address(sys.argv[1])
allowed = str(a)=="127.0.0.1" if sys.argv[2]=="1" else a in ipaddress.IPv4Network("100.64.0.0/10")
if not allowed or str(a)!=sys.argv[1]:
    raise SystemExit("Require exact local loopback (with --local) or gateway Tailscale IPv4")
PY2
read -r type blob comment < "$pub"
[[ $type == ssh-ed25519 && $blob =~ ^[A-Za-z0-9+/]+={0,2}$ && $(awk 'END{print NR}' "$pub") == 1 ]] || { echo 'Require one Ed25519 public key.' >&2; exit 2; }
ssh-keygen -lf "$pub" >/dev/null
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
user=mcp2-l"$level"
! id "$user" >/dev/null 2>&1 || { echo "Existing role: inspect manually, no changes." >&2; exit 1; }
base=/var/lib/tailscale-mcp-v2
lib=/usr/local/libexec/tailscale-mcp-v2
cfg=/etc/tailscale-mcp-v2
# A shared config directory is allowed only for an explicitly selected, already installed local gateway.
if [[ $local_mode == 1 ]]; then
  [[ -d $cfg && ! -L $cfg && -d /opt/tailscale-mcp-v2 && ! -L /opt/tailscale-mcp-v2 && -d /var/lib/mcp2-gateway && ! -L /var/lib/mcp2-gateway && -f /opt/tailscale-mcp-v2/gateway.py ]] || { echo "Install local gateway first." >&2; exit 1; }
  [[ $(stat -c '%u:%a' "$cfg") == "0:755" ]] || { echo "Unexpected config directory owner/mode." >&2; exit 1; }
  id mcp2-gateway >/dev/null
fi
# If target suite already exists, never overwrite deployed code or target policy.
if [[ -e $lib || -L $lib || -e $base || -L $base ]]; then
  [[ -d $lib && -d $cfg && -d $base && ! -L $lib && ! -L $cfg && ! -L $base ]] || { echo "Partial/unexpected install; inspect first." >&2; exit 1; }
  for f in common.py workspace.py target.py approvals.py; do cmp -s "$f" "$lib/$f" || { echo "Different installed code: $f. Stop." >&2; exit 1; }; done
  [[ -f $cfg/target-policy.json ]] || { echo "Policy missing." >&2; exit 1; }
  if [[ -f $base/local-mode ]]; then
    [[ $local_mode == 1 ]] || { echo "Existing local target; do not add a remote-source role." >&2; exit 1; }
  else
    [[ $local_mode == 0 ]] || { echo "Existing remote target; use migration guide." >&2; exit 1; }
  fi
else
  if [[ $local_mode == 0 && ( -e $cfg || -L $cfg ) ]]; then
    echo "Existing config: select explicit local mode or inspect manually." >&2; exit 1
  fi
  [[ ! -e $cfg/target-policy.json && ! -L $cfg/target-policy.json ]] || { echo "Existing target policy; stop." >&2; exit 1; }
  install -d -m 0755 -o root -g root "$base" "$lib"
  if [[ $local_mode == 0 ]]; then install -d -m 0755 -o root -g root "$cfg"; fi
  install -m 0644 -o root -g root common.py workspace.py "$lib/"
  install -m 0755 -o root -g root target.py approvals.py "$lib/"
  install -m 0644 -o root -g root target-policy.example.json "$cfg/target-policy.json"
  install -d -m 0700 -o root -g root "$base/approval"
  if [[ $local_mode == 1 ]]; then install -m 0600 -o root -g root /dev/null "$base/local-mode"; fi
fi
for key_file in "$base"/mcp2-l*/.ssh/authorized_keys; do
  if [[ -f $key_file ]] && grep -Fq "ssh-ed25519 $blob " "$key_file"; then
    echo "This key is already authorized for another role. Use a distinct role key." >&2; exit 1
  fi
done
homepath="$base/$user"
[[ ! -e $homepath ]] || { echo "Unexpected role home. Stop." >&2; exit 1; }
if [[ $level == 2 ]]; then
  [[ ! -e $base/workspace ]] || { echo "Existing workspace. Stop." >&2; exit 1; }
fi
if [[ $level =~ ^[345]$ ]]; then
  command -v sudo >/dev/null; command -v visudo >/dev/null
  [[ ! -e /etc/sudoers.d/tailscale-mcp-v2-"$user" ]] || { echo "Existing sudoers rule. Stop." >&2; exit 1; }
fi
useradd --system --no-create-home --home-dir "$homepath" --shell /bin/sh "$user"
install -d -m 0755 -o root -g root "$homepath" "$homepath/.ssh"
printf 'restrict,from="%s",command="%s/target.py" ssh-ed25519 %s mcp2-role\n' "$ip" "$lib" "$blob" > "$homepath/.ssh/authorized_keys"
chown root:root "$homepath/.ssh/authorized_keys"
chmod 0644 "$homepath/.ssh/authorized_keys"
if [[ $level == 2 ]]; then
  install -d -m 0700 -o "$user" -g "$user" "$base/workspace"
fi
if [[ $level =~ ^[345]$ ]]; then
  tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
  # The "" argument restriction is essential: role can invoke only the no-argument remote protocol, never approval CLI.
  printf '%s ALL=(root) NOPASSWD: %s/approvals.py ""\n' "$user" "$lib" > "$tmp"
  visudo -cf "$tmp"
  install -m 0440 -o root -g root "$tmp" /etc/sudoers.d/tailscale-mcp-v2-"$user"
fi
echo "Role L$level installed with forced command. No sshd config, Tailscale policy or firewall changed."
echo 'Trusted SSH host fingerprint and PUBLIC key (verify on target console):'
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
cat /etc/ssh/ssh_host_ed25519_key.pub
