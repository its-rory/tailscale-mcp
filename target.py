#!/usr/bin/python3 -I
"""ForceCommand entrypoint. Fixed role according to Unix account."""
from __future__ import annotations
import os, sys
sys.path.insert(0,os.path.dirname(os.path.realpath(__file__)))
import json,pwd,syslog
from pathlib import Path
from common import MAX_INPUT, MAX_WIRE, SERVICE, Denied, require, exact, fields_json, output, command, bounded_exec, decode_wire, config_json, path_parts, REQUEST_ID
from workspace import Workspace

WORKSPACE=Path("/var/lib/tailscale-mcp-v2/workspace")
POLICY=Path("/etc/tailscale-mcp-v2/target-policy.json")
MONITOR_SERVICES={"ssh.service","sshd.service","nginx.service","caddy.service","tailscaled.service","docker.service"}
ROLE_USERS={"mcp2-l1":1,"mcp2-l2":2,"mcp2-l3":3,"mcp2-l4":4,"mcp2-l5":5}
TASKS={
    "git_status":["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","status","--short"],
    "git_diff":["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","--no-pager","diff","--no-ext-diff","--no-textconv"],
    "git_log":["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","--no-pager","log","-10","--oneline"],
    "python_unittest":["/usr/bin/python3","-B","-m","unittest","discover","-s","tests","-v"],
}
def sandbox_argv(task, root=WORKSPACE):
    require(task in TASKS,"Unknown development task.")
    require(Path("/usr/bin/bwrap").is_file() and Path("/usr/bin/prlimit").is_file(),"Bubblewrap/prlimit missing. No unsandboxed fallback.")
    a=["/usr/bin/prlimit","--nproc=24","--as=268435456","--cpu=20","--fsize=16777216","--nofile=256","--core=0","--","/usr/bin/bwrap","--unshare-all","--die-with-parent","--new-session","--clearenv",
       "--ro-bind","/usr","/usr","--proc","/proc","--dev","/dev","--size","33554432","--tmpfs","/tmp",
       "--dir","/etc","--dir","/work","--ro-bind",str(root),"/work","--chdir","/work",
       "--setenv","HOME","/tmp","--setenv","PATH","/usr/bin:/bin",
       "--setenv","LC_ALL","C","--setenv","GIT_CONFIG_NOSYSTEM","1",
       "--setenv","GIT_CONFIG_GLOBAL","/dev/null","--setenv","PYTHONDONTWRITEBYTECODE","1"]
    for name in ("bin","sbin","lib","lib64"):
        path=Path("/"+name)
        if path.is_symlink():
            target=os.readlink(path)
            require(target.startswith("usr/") or target.startswith("/usr/"),"Unsupported system directory layout.")
            a+=["--symlink",target,str(path)]
        elif path.is_dir():
            a+=["--ro-bind",str(path),str(path)]
    return [*a,"--",*TASKS[task]]

def dispatch(req,level,root=WORKSPACE,runner=command):
    require(isinstance(req,dict),"Request must be an object.")
    op=req.get("op")
    # Individually confined target accounts (not cumulative on the target).
    if level==1:
        if op in ("health","memory","disk"):
            exact(req,("op",))
            if op=="health":
                results=[runner(argv,timeout=8) for argv in (["/usr/bin/hostname"],["/usr/bin/uptime"],["/usr/bin/uname","-sr"])]
                return output(all(r["ok"] for r in results),results=results)
            argv=["/usr/bin/free","-h"] if op=="memory" else ["/usr/bin/df","-h","-l","-x","tmpfs","-x","devtmpfs"]
            return runner(argv,timeout=10)
        if op=="service_status":
            exact(req,("op","service"))
            service=req["service"]
            require(isinstance(service,str) and service in MONITOR_SERVICES,"Service not allowlisted for monitoring.")
            return runner(["/usr/bin/systemctl","show","--no-pager","--property=LoadState,ActiveState,SubState","--",service],timeout=10)
        raise Denied("Monitoring role cannot access files or execute operations.")
    if level==2:
        ws=Workspace(root)
        if op=="list_files":
            exact(req,("op","path")); return ws.list(req["path"])
        if op=="read_file":
            exact(req,("op","path")); return ws.read(req["path"])
        if op=="write_file":
            exact(req,("op","path","content","expected_sha256"))
            return ws.write(req["path"],req["content"],req["expected_sha256"])
        if op=="mkdir":
            exact(req,("op","path")); return ws.mkdir(req["path"])
        if op=="task":
            exact(req,("op","task")); require(isinstance(req["task"],str),"Invalid task.")
            # No external network; project mounted read-only. No secrets or host home mounted.
            return runner(sandbox_argv(req["task"],root),timeout=25,limit=16*1024)
        raise Denied("Developer role cannot perform privileged operations.")
    if level in (3,4,5):
        require(op in (("root_run","root_status") if level==5 else ("propose","status","execute")),
                "Operation not allowed for this privileged role.")
        data=json.dumps(req,ensure_ascii=False).encode()
        result=bounded_exec(["/usr/bin/sudo","-n","--","/usr/local/libexec/tailscale-mcp-v2/approvals.py"],
                            data=data,timeout=30,limit=MAX_WIRE)
        return decode_wire(result)
    raise Denied("Unrecognized role.")

def main():
    os.umask(0o077); syslog.openlog("mcp2-target")
    role=pwd.getpwuid(os.geteuid()).pw_name
    req={}
    try:
        require(role in ROLE_USERS,"Invalid target user.")
        require(os.environ.get("SSH_ORIGINAL_COMMAND")=="mcp-v2","Forced command; shell and SFTP forbidden.")
        req=fields_json(sys.stdin.buffer.read(MAX_INPUT+1))
        res=dispatch(req,ROLE_USERS[role])
    except (Denied,ValueError,TypeError,KeyError,UnicodeError,OSError) as e:
        res=output(False,error=str(e) if isinstance(e,Denied) else "Operation refused or unavailable; inspect target journal.")
    # Audit operation/outcome only; no raw content or untrusted text in journal.
    op=req.get("op","invalid") if isinstance(req,dict) else "invalid"
    known={"health","memory","disk","service_status","list_files","read_file","write_file","mkdir","task","propose","status","execute","root_run","root_status"}
    meta={}
    if res.get("ok") and isinstance(req,dict) and isinstance(req.get("path"),str):
        try: path_parts(req["path"],root_ok=True);meta["path"]=req["path"]
        except Denied: pass
    syslog.syslog(syslog.LOG_NOTICE,f"role={role} op={op if isinstance(op,str) and op in known else 'invalid'} ok={res.get('ok')} meta={json.dumps(meta,ensure_ascii=True)}")
    print(json.dumps(res,ensure_ascii=False))

if __name__=="__main__": main()
