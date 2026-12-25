#!/usr/bin/env python3
"""Interactive fresh-install wizard. Local loopback or Tailscale SSH; only public keys cross machines."""
import json, os, re, ipaddress, socket, subprocess, sys, tempfile
from pathlib import Path
from common import ALIAS, config_json

SRC=Path(__file__).resolve().parent
CFG=Path("/etc/tailscale-mcp-v2")
LIB=Path("/usr/local/libexec/tailscale-mcp-v2")
OPT=Path("/opt/tailscale-mcp-v2")
STATE=Path("/var/lib/tailscale-mcp-v2")
GATEWAY=Path("/var/lib/mcp2-gateway")
NET=ipaddress.IPv4Network("100.64.0.0/10")
PENDING=CFG/"deployment-pending.json"

def check(ok,msg):
    if not ok: raise ValueError(msg)
def run(args, **kw):
    return subprocess.run([str(a) for a in args], check=True, **kw)
def out(args):
    return run(args,stdout=subprocess.PIPE,text=True).stdout.strip()
def tail_ip(s):
    ip=ipaddress.IPv4Address(s)
    check(ip in NET and str(ip)==s,"需要真实 Tailscale IPv4 地址")
    return s
def get_ip():
    return tail_ip(out(["tailscale","ip","-4"]))
def alias(s):
    check(isinstance(s,str) and ALIAS.fullmatch(s),"服务器名称格式错误")
    return s
def public_key(s):
    check(isinstance(s,str),"公钥格式错误")
    parts=s.split()
    check(len(parts)>=2 and parts[0]=="ssh-ed25519" and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}",parts[1]),"需要 Ed25519 公钥")
    key=" ".join(parts[:2])
    with tempfile.NamedTemporaryFile(mode="w") as f:
        f.write(key+"\n"); f.flush()
        run(["ssh-keygen","-lf",f.name],stdout=subprocess.DEVNULL)
    return key
def get_json(prompt):
    check(sys.stdin.isatty(),"需要交互式 SSH 终端")
    data=json.loads(input(prompt).strip())
    check(isinstance(data,dict),"需要 JSON 对象")
    return data
def write_new(path,data,mode=0o600):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"w") as f: f.write(data); f.flush(); os.fsync(f.fileno())
def replace_json(path,data,mode=0o644):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix=".deploy-")
    try:
        with os.fdopen(fd,"w") as f:
            os.fchmod(f.fileno(),mode); f.write(json.dumps(data,indent=2)+"\n"); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def fresh(paths):
    for p in paths: check(not os.path.lexists(p),f"检测到已安装/部分安装：{p}；不自动覆盖，请使用 README 升级流程。")
def packages(*pkgs):
    run(["apt-get","update"])
    run(["apt-get","install","-y",*pkgs])
def pick_profile(default):
    name=alias(input(f"目标服务器名称 [{default}]: ").strip() or default)
    lv=int(input("最高权限 1-5 [1]（5 = 完整免审批 root）: ").strip() or "1")
    check(1<=lv<=5,"权限只能为 1-5")
    if lv==5:
        check(input("L5 密钥等同 root 凭据。输入 ENABLE ROOT 继续: ")=="ENABLE ROOT","未启用 L5")
    return name,lv

def gateway_install(name,lv):
    run(["bash",SRC/"install-gateway.sh"])
    return {str(i):public_key(out([SRC/"new-gateway-key.sh",name,str(i)])) for i in range(1,lv+1)}

def role_deps(keys):
    deps=["python3","openssh-client"]
    if "2" in keys: deps+=["bubblewrap","git","util-linux"]
    if any(i in keys for i in ("3","4","5")): deps+=["sudo"]
    return deps

def ssh_preflight(port,local=False):
    check(Path("/usr/sbin/sshd").is_file(),"先准备普通 OpenSSH 及现有可信管理会话；不会自动修改 SSH 配置")
    run(["/usr/sbin/sshd","-t"])
    hostkey=public_key(Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text())
    if local:
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=3): pass
        except OSError as e:
            raise ValueError("普通 SSH 未在指定的 IPv4 回环端口监听；请核验现有 sshd 设置，安装器不会自动修改。") from e
    return hostkey

def install_roles(keys,source,local=False):
    check((local and source=="127.0.0.1") or (not local and tail_ip(source)==source),"Invalid SSH source")
    with tempfile.TemporaryDirectory() as tmp:
        for i,key in sorted(keys.items()):
            p=Path(tmp)/("l"+i+".pub"); p.write_text(key+"\n")
            args=["bash",SRC/"install-target.sh"]+(["--local"] if local else [])
            run([*args,source,i,p])

def enable_root(keys):
    if "5" in keys:
        policy=config_json(CFG/"target-policy.json")
        policy["allow_root_exec_without_approval"]=True
        replace_json(CFG/"target-policy.json",policy)

def input_port():
    port=int(input("普通 OpenSSH 实际监听端口 [22]: ").strip() or "22")
    check(1<=port<=65535,"端口无效")
    return port

def gateway():
    fresh((CFG,OPT,GATEWAY,LIB,STATE))
    ip=get_ip()
    name,lv=pick_profile("vps-1")
    packages("python3","python3-venv","openssh-client")
    keys=gateway_install(name,lv)
    bundle={"kind":"mcp2-gateway-v1","alias":name,"gateway_ip":ip,"keys":keys}
    write_new(PENDING,json.dumps(bundle)+"\n")
    print("\n在目标服务器运行 install.sh target，然后通过可信管理员终端粘贴以下整行（只有公钥）：")
    print(json.dumps(bundle,separators=(",",":")))
def validate_bundle(b):
    check(set(b)=={"kind","alias","gateway_ip","keys"} and b["kind"]=="mcp2-gateway-v1","无效网关配置信息")
    alias(b["alias"]); tail_ip(b["gateway_ip"])
    keys=b["keys"]
    check(isinstance(keys,dict) and 1<=len(keys)<=5 and set(keys)=={str(i) for i in range(1,len(keys)+1)},"权限清单错误")
    keys={k:public_key(v) for k,v in keys.items()}
    check(len(set(keys.values()))==len(keys),"禁止跨角色复用密钥")
    return keys
def target():
    fresh((CFG,OPT,GATEWAY,LIB,STATE))
    ip=get_ip()
    b=get_json("粘贴网关输出的整行 JSON: ")
    keys=validate_bundle(b)
    check(ip!=b["gateway_ip"],"双机模式网关与目标必须是两台独立机器；单机请使用 local")
    port=input_port()
    hostkey=ssh_preflight(port)
    if "5" in keys:
        check(input("确认来自你信任的网关。L5 可执行任意 root 命令且免审批。输入 ENABLE ROOT: ")=="ENABLE ROOT","未启用 L5")
    packages(*role_deps(keys))
    install_roles(keys,b["gateway_ip"])
    enable_root(keys)
    print("\n通过可信目标管理员终端复制以下整行到网关 install.sh connect：")
    print(json.dumps({"kind":"mcp2-target-v1","alias":b["alias"],"gateway_ip":b["gateway_ip"],"address":ip,"port":port,"hostkey":hostkey,"levels":sorted(keys)},separators=(",",":")))
    print("L3/L4 操作白名单初始为空；按 README 配置。SSH 防火墙与 Tailscale ACL 未修改。")

def verify_and_configure(name,ip,port,keys,key,local=False):
    fresh((CFG/"gateway.json",))
    check((local and ip=="127.0.0.1") or (not local and tail_ip(ip)==ip),"Invalid target address")
    host=ip if port==22 else f"[{ip}]:{port}"
    hosts=CFG/"known_hosts"
    check(hosts.is_file() and not hosts.is_symlink() and hosts.stat().st_size==0,"已有主机密钥记录；不自动覆盖")
    paths={i:str(GATEWAY/".ssh"/(name+"-l"+i)) for i in keys}
    fd,testfile=tempfile.mkstemp(prefix=".known-test-",dir=CFG)
    try:
        with os.fdopen(fd,"w") as f:
            os.fchmod(f.fileno(),0o644); f.write(host+" "+key+"\n")
        def probe(level,req,remote_cmd="mcp-v2"):
            bind=["-b","127.0.0.1"] if local else []
            argv=["runuser","-u","mcp2-gateway","--","/usr/bin/ssh","-4","-F","/dev/null","-T",*bind,
                  "-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","GlobalKnownHostsFile=/dev/null",
                  "-o","UserKnownHostsFile="+testfile,"-o","IdentitiesOnly=yes","-o","PreferredAuthentications=publickey",
                  "-o","PasswordAuthentication=no","-o","KbdInteractiveAuthentication=no","-o","ForwardAgent=no",
                  "-o","ClearAllForwardings=yes","-o","ConnectTimeout=8","-i",paths[level],"-p",str(port),
                  "mcp2-l"+level+"@"+ip,remote_cmd]
            r=run(argv,input=json.dumps(req),text=True,stdout=subprocess.PIPE,timeout=40)
            data=json.loads(r.stdout)
            check(isinstance(data,dict) and type(data.get("ok")) is bool,"无效角色响应")
            return data
        check(probe("1",{"op":"health"})["ok"],"L1 健康检查失败；不激活配置")
        check(not probe("1",{"op":"read_file","path":"x"})["ok"],"L1 权限隔离验证失败")
        # Check each installed role by a read-only operation; do not run privileged jobs.
        for level in sorted(keys):
            check(not probe(level,{},"id")["ok"],f"L{level} SSH 强制命令检查失败")
            if level=="2":
                check(probe(level,{"op":"list_files","path":""})["ok"],"L2 工作区检查失败")
            elif level in ("3","4","5"):
                op="root_status" if level=="5" else "status"
                status=probe(level,{"op":op,"actor":"private-tunnel","request_id":"0"*32})
                check(not status["ok"] and status.get("error")=="Unknown request.",f"L{level} 特权代理查询检查失败")
        os.replace(testfile,hosts)
        spec={"address":ip,"port":port,"keys":paths,"transport":"local" if local else "tailscale"}
        cfg={"targets":{name:spec},"known_hosts":str(hosts),"audit_file":str(GATEWAY/"audit/gateway.log"),"private":{"max_level":len(keys),"targets":[name]},"oauth_subjects":{},"oauth":None}
        # The local policy remains disabled until connection verification passes.
        if local: enable_root(keys)
        write_new(CFG/"gateway.json",json.dumps(cfg,indent=2)+"\n",0o644)
    finally:
        if os.path.exists(testfile): os.unlink(testfile)
    print("已安装角色的基础 SSH 检查通过，网关配置已写入。没有运行 root 任务；实际运维操作仍需验收。")
    print("下一步：在 OpenAI Platform 创建 Secure MCP Tunnel，在网关安装官方 tunnel-client。")
    print("https://developers.openai.com/api/docs/guides/secure-mcp-tunnels")
    print("MCP 命令：/opt/tailscale-mcp-v2/venv/bin/python /opt/tailscale-mcp-v2/gateway.py")

def connect():
    check(PENDING.is_file(),"先执行 gateway 阶段")
    p=config_json(PENDING); keys=validate_bundle(p)
    b=get_json("粘贴从可信目标终端取得的整行 JSON（包含主机公钥）: ")
    check(set(b)=={"kind","alias","gateway_ip","address","port","hostkey","levels"} and b["kind"]=="mcp2-target-v1","无效目标信息")
    check(b["alias"]==p["alias"] and b["gateway_ip"]==p["gateway_ip"]==get_ip() and b["levels"]==sorted(keys),"目标配置与网关不匹配")
    ip=tail_ip(b["address"]); check(ip!=p["gateway_ip"],"双机模式目标不能与网关相同")
    port=b["port"]; check(type(port) is int and 1<=port<=65535,"无效端口")
    verify_and_configure(p["alias"],ip,port,keys,public_key(b["hostkey"]))

def local():
    # Fresh install only, no conversion or overwrite of existing roles/config.
    fresh((CFG,OPT,GATEWAY,LIB,STATE))
    name,lv=pick_profile("localhost-vps")
    port=input_port()
    hostkey=ssh_preflight(port,local=True)
    planned={str(i):None for i in range(1,lv+1)}
    packages(*role_deps(planned),"python3-venv")
    keys=gateway_install(name,lv)
    install_roles(keys,"127.0.0.1",local=True)
    verify_and_configure(name,"127.0.0.1",port,keys,hostkey,local=True)
def main():
    check(os.geteuid()==0,"请使用 sudo bash install.sh <local|gateway|target|connect>")
    check(sys.stdin.isatty(),"请在交互式终端运行，不要把脚本直接通过管道传入 bash")
    stage=sys.argv[1] if len(sys.argv)==2 else input("部署模式 local（单机） / gateway（双机网关） / target（双机目标） / connect（双机连接）: ").strip()
    check(stage in ("local","gateway","target","connect"),"参数仅支持 local、gateway、target、connect")
    {"local":local,"gateway":gateway,"target":target,"connect":connect}[stage]()
if __name__=="__main__":
    try: main()
    except (ValueError,OSError,subprocess.SubprocessError,KeyboardInterrupt,EOFError,KeyError,TypeError) as e:
        print("部署停止："+str(e),file=sys.stderr); sys.exit(1)
