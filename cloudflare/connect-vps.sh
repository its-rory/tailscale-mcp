#!/bin/bash
# Connect an EXISTING tailscale-mcp v2.3 gateway. Never run from curl | bash.
set -euo pipefail
umask 077
fail(){ printf '停止：%s\n' "$*" >&2; exit 1; }
[[ $(id -u) == 0 && -t 0 ]] || fail "请在网关 VPS 的交互式 root 终端执行。"
[[ $# == 2 || $# == 3 ]] || fail "用法: bash connect-vps.sh https://<worker-host> https://<origin-host> [回环端口，默认18787]"
issuer=$1
origin=$2
port=${3:-18787}
[[ $port =~ ^[1-9][0-9]{3,4}$ ]] && ((port >= 1024 && port <= 65535)) || fail "回环端口必须为 1024–65535 的十进制整数。"
[[ $issuer =~ ^https://[a-z0-9][a-z0-9.-]+[a-z0-9]$ && $origin =~ ^https://[a-z0-9][a-z0-9.-]+[a-z0-9]$ && $issuer != "$origin" ]] || fail "需要两个不同的 HTTPS 主机名，不可带路径。"
origin_host=${origin#https://}
cfgdir=/etc/tailscale-mcp-v2
base=/opt/tailscale-mcp-v2
python=$base/venv/bin/python
gateway_unit=tailscale-mcp-cloudflare.service
tunnel_unit=tailscale-mcp-cloudflared.service
[[ -x $python && -f $cfgdir/gateway.json && -f $base/gateway.py && -d /run/systemd/system ]] || fail "未找到 v2.3 安装。"
id mcp2-gateway >/dev/null || fail "缺少网关用户。"
command -v ss >/dev/null || fail "缺少 ss。"
for p in "$base/gateway-cloudflare.py" "$cfgdir/cloudflare-gateway.json" "$cfgdir/cloudflare-introspection-secret" "$cfgdir/cloudflare-tunnel-token" "/etc/systemd/system/$gateway_unit" "/etc/systemd/system/$tunnel_unit"; do
  [[ ! -e $p && ! -L $p ]] || fail "已有 Cloudflare 配置 $p；先检查现有部署，不覆盖。"
done
[[ -z $(ss -H -lnt "sport = :$port") ]] || fail "$port 已有监听；不要结束现有服务。"
# Pin the exact published v2.3 source, then use a separate copy for this connector.
# The previously installed gateway.py and all its existing services remain unchanged.
echo "79bc7ea644d072b01fc222bf66be20cfe4acf86d1aeb6292229bc016f7fc75ed  $base/gateway.py" | sha256sum -c - || fail "现有 gateway.py 不匹配已发布的 v2.3；为避免覆盖自定义代码，停止。"
echo "本次 Cloudflare MCP 仅监听 127.0.0.1:$port。请确保专用 Tunnel 的源站端口一致。"
"$python" - "$cfgdir/gateway.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); p=d["private"]
assert type(p["max_level"]) is int and 1<=p["max_level"]<=5
assert p["targets"] and all(x in d["targets"] for x in p["targets"])
print("现有私有网关权限上限:",p["max_level"],"；目标:",", ".join(p["targets"]))
PY
read -r -p 'Cloudflare OAuth 权限上限 1-5 [1]：' max
max=${max:-1}
[[ $max =~ ^[1-5]$ ]] || fail "权限无效。"
"$python" - "$cfgdir/gateway.json" "$max" <<'PY'
import json,sys
assert int(sys.argv[2])<=json.load(open(sys.argv[1]))["private"]["max_level"],"不能超过现有网关权限"
PY
if [[ $max == 5 ]]; then
  read -r -p 'OAuth L5 = 完整 root。确认仅本人可信 ChatGPT 使用，输入 ENABLE ROOT：' confirm
  [[ $confirm == 'ENABLE ROOT' ]] || fail "未明确启用 L5。"
fi
if ! command -v cloudflared >/dev/null; then
  echo "请先从 Cloudflare 官方签名包仓库安装 cloudflared（2025.4.0 或更新）："
  echo "https://developers.cloudflare.com/tunnel/features/locally-managed-tunnels/create-local-tunnel/"
  fail "cloudflared 尚未安装；未改变 MCP 配置。"
fi
cfbin=$(command -v cloudflared)
[[ $cfbin =~ ^/[a-zA-Z0-9_./-]+$ && -x $cfbin ]] || fail "cloudflared 路径无效。"
"$cfbin" tunnel run --help | grep -q -- '--token-file' || fail "cloudflared 版本过旧。"
# Store staging files in a root-only temp dir; avoid persistent changes until credential checks.
tmp=$(mktemp -d)
started_gateway=0
started_tunnel=0
installed=0
cleanup(){
  rc=$?
  if ((rc != 0 && installed)); then
    ((started_tunnel == 0)) || systemctl disable --now "$tunnel_unit" >/dev/null 2>&1 || true
    ((started_gateway == 0)) || systemctl disable --now "$gateway_unit" >/dev/null 2>&1 || true
    rm -f -- "$base/gateway-cloudflare.py" "/etc/systemd/system/$gateway_unit" "/etc/systemd/system/$tunnel_unit" "$cfgdir/cloudflare-gateway.json" "$cfgdir/cloudflare-introspection-secret" "$cfgdir/cloudflare-tunnel-token"
    systemctl daemon-reload || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
"$python" - "$base/gateway.py" "$tmp/gateway-cloudflare.py" "$port" <<'PYCODE'
import hashlib,sys
from pathlib import Path
src,dest,port=sys.argv[1:]
data=Path(src).read_bytes()
if hashlib.sha256(data).hexdigest()!="79bc7ea644d072b01fc222bf66be20cfe4acf86d1aeb6292229bc016f7fc75ed":
    raise SystemExit("现有 v2.3 gateway.py 内容发生变化；停止。")
old=b'host="127.0.0.1",port=8787,'
new=f'host="127.0.0.1",port={int(port)},'.encode()
if data.count(old)!=1 or not 1024<=int(port)<=65535:
    raise SystemExit("无法安全设置独立回环端口。")
patched=data.replace(old,new)
compile(patched,dest,"exec")
Path(dest).write_bytes(patched)
PYCODE
"$python" - "$tmp/secret" <<'PY'
import pathlib,secrets,sys
pathlib.Path(sys.argv[1]).write_text(secrets.token_hex(32))
PY
echo
echo '请在 Cloudflare Worker 的 Settings > Variables and Secrets 中添加：'
echo '类型：Secret；名称：INTROSPECTION_SECRET；值：以下随机字符串（不要发到聊天或 GitHub）：'
cat "$tmp/secret"; echo
echo '保存并部署 Worker 后，按 Enter。'
read -r
# A token that was never issued must be inactive. Incorrect Basic auth must be rejected.
"$python" - "$issuer" "$tmp/secret" <<'PY'
import sys,pathlib,httpx
url=sys.argv[1]+"/oauth/introspect"
secret=pathlib.Path(sys.argv[2]).read_text()
with httpx.Client(timeout=15,follow_redirects=False,trust_env=False) as c:
    r=c.post(url,data={"token":"never-issued-probe"},auth=("vps-gateway","not-a-secret"))
    if r.status_code!=401: raise SystemExit("未通过无效凭据拒绝检查。确认 Worker Secret 已部署。")
    r=c.post(url,data={"token":"never-issued-probe"},auth=("vps-gateway",secret))
    if r.status_code!=200 or r.json().get("active") is not False: raise SystemExit("Worker introspection 验证未通过。")
print("Worker 独立认证检查通过。")
PY
echo '从 Cloudflare Networking > Tunnels > 此专用 Tunnel > Overview 复制 Tunnel token。'
read -r -s -p '粘贴 Tunnel token（输入隐藏）：' token; echo
[[ $token =~ ^[a-zA-Z0-9+/=_-]{50,2000}$ ]] || fail "Tunnel token 格式无效。"
printf '%s' "$token" > "$tmp/token"; unset token
"$python" - "$cfgdir/gateway.json" "$tmp/gateway.json" "$issuer" "$origin_host" "$max" <<'PY'
import json,sys
from pathlib import Path
src,dest,issuer,origin,level=sys.argv[1:]
d=json.loads(Path(src).read_text())
d["oauth_subjects"]={"vps-owner":{"max_level":int(level),"targets":d["private"]["targets"]}}
d["oauth"]={"issuer":issuer,"resource":issuer+"/mcp","introspection_url":issuer+"/oauth/introspect","introspection_client_id":"vps-gateway","secret_file":"/etc/tailscale-mcp-v2/cloudflare-introspection-secret","allowed_hosts":[origin]}
Path(dest).write_text(json.dumps(d,indent=2)+"\n")
PY
cat > "$tmp/gateway.service" <<'UNIT'
[Unit]
Description=Tailscale MCP OAuth HTTP gateway (Cloudflare)
Wants=network-online.target
After=network-online.target
[Service]
User=mcp2-gateway
Group=mcp2-gateway
WorkingDirectory=/var/lib/mcp2-gateway
Environment=HOME=/var/lib/mcp2-gateway
ExecStart=/opt/tailscale-mcp-v2/venv/bin/python /opt/tailscale-mcp-v2/gateway-cloudflare.py --config /etc/tailscale-mcp-v2/cloudflare-gateway.json --transport oauth-http
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/mcp2-gateway
[Install]
WantedBy=multi-user.target
UNIT
cat > "$tmp/tunnel.service" <<UNIT
[Unit]
Description=Dedicated Cloudflare Tunnel for Tailscale MCP
Wants=network-online.target
After=network-online.target $gateway_unit
Requires=$gateway_unit
[Service]
DynamicUser=true
LoadCredential=tunnel-token:$cfgdir/cloudflare-tunnel-token
ExecStart=$cfbin tunnel --no-autoupdate run --token-file %d/tunnel-token
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
[Install]
WantedBy=multi-user.target
UNIT
installed=1
install -o root -g root -m 0644 "$tmp/gateway-cloudflare.py" "$base/gateway-cloudflare.py"
install -o root -g mcp2-gateway -m 0640 "$tmp/gateway.json" "$cfgdir/cloudflare-gateway.json"
install -o root -g mcp2-gateway -m 0640 "$tmp/secret" "$cfgdir/cloudflare-introspection-secret"
install -o root -g root -m 0600 "$tmp/token" "$cfgdir/cloudflare-tunnel-token"
install -m 0644 "$tmp/gateway.service" "/etc/systemd/system/$gateway_unit"
install -m 0644 "$tmp/tunnel.service" "/etc/systemd/system/$tunnel_unit"
systemctl daemon-reload
started_gateway=1
systemctl enable --now "$gateway_unit"
for i in {1..15}; do
  if "$python" - "$origin_host" "$port" <<'PY'
import httpx,sys
try:
    r=httpx.post(f"http://127.0.0.1:{int(sys.argv[2])}/mcp",headers={"Host":sys.argv[1],"Accept":"application/json, text/event-stream"},json={"jsonrpc":"2.0","id":1,"method":"tools/list"},timeout=2,trust_env=False)
    sys.exit(0 if r.status_code==401 else 1)
except httpx.HTTPError: sys.exit(1)
PY
  then break; fi
  [[ $i != 15 ]] || fail "回环 MCP 未通过 401 检查；自动清理本次新增配置。"
  sleep 1
done
[[ $(ss -H -lnt "sport = :$port" | awk '{print $4}') == "127.0.0.1:$port" ]] || fail "监听范围异常。"
started_tunnel=1
systemctl enable --now "$tunnel_unit"
sleep 3
systemctl is-active --quiet "$gateway_unit" && systemctl is-active --quiet "$tunnel_unit" || fail "新服务未运行。"
echo "本地检查通过。已启动独立 Gateway 和 Tunnel；原 SSH、Tailscale、安装配置未改。"
echo "MCP URL: $issuer/mcp"
echo "Tunnel 在线情况、OAuth 授权与实际工具调用仍需端到端验收。"
