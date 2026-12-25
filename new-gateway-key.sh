#!/bin/bash
set -euo pipefail
[[ $(id -u) == 0 && $# == 2 ]] || { echo "Usage: sudo $0 SERVER_ALIAS LEVEL" >&2; exit 2; }
alias=$1; level=$2
[[ $alias =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$ && $level =~ ^[1-5]$ ]] || exit 2
key=/var/lib/mcp2-gateway/.ssh/"$alias"-l"$level"
[[ ! -e $key && ! -e $key.pub ]] || { echo "Existing key. Stop." >&2; exit 1; }
runuser -u mcp2-gateway -- ssh-keygen -q -t ed25519 -N '' -C "mcp2-$alias-l$level" -f "$key"
cat "$key.pub"
