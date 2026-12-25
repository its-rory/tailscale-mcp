#!/usr/bin/python3 -I
"""Root-owned target broker: L3/L4 approval, explicitly enabled L5 direct root execution."""
from __future__ import annotations
import os, sys
# -I excludes the script directory. Only import from this root-owned deployment directory.
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import hashlib, json, secrets, sqlite3, time, argparse, syslog, re, stat
from contextlib import closing, contextmanager
from pathlib import Path
from common import ACTIONS, REQUEST_ID, Denied, MAX_INPUT, MAX_ROOT_SCRIPT, require, exact, output, fields_json, command, config_json

POLICY = Path("/etc/tailscale-mcp-v2/target-policy.json")
DB = Path("/var/lib/tailscale-mcp-v2/approval/requests.sqlite3")
ROLE_USERS={"mcp2-l3":3,"mcp2-l4":4,"mcp2-l5":5}
PENDING_TTL=900
APPROVE_TTL={3:300,4:90}
ROOT_TIMEOUT=300
ROOT_SCRIPTS=DB.parent/"root_scripts"
MAX_PENDING=25
ACTOR=re.compile(r"(?:private-tunnel|[0-9a-f]{16})\Z")

def actor_valid(actor):
    require(isinstance(actor,str) and ACTOR.fullmatch(actor),"Invalid authenticated actor.")

def canonical_policy(data):
    expected={"services","containers","packages","timezones","allow_reboot"}
    optional={"allow_root_exec","allow_root_exec_without_approval"}
    require(isinstance(data,dict) and expected<=set(data)<=expected|optional,"Invalid target policy fields.")
    # v2.1's old root-approval flag must never silently grant direct root.
    require(all(type(data[k]) is bool for k in ("allow_reboot",*optional) if k in data),"Invalid privileged policy flag.")
    data={**data,"allow_root_exec":data.get("allow_root_exec",False),
          "allow_root_exec_without_approval":data.get("allow_root_exec_without_approval",False)}
    for name, pattern in [(v[1],v[2]) for v in ACTIONS.values() if v[2]]:
        values=data[name]
        require(isinstance(values,list) and len(values)<=100 and
                all(isinstance(v,str) and pattern.fullmatch(v) for v in values),"Invalid target policy.")
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest()

def validate_action(policy, level, action, resource):
    require(isinstance(action,str) and action in ACTIONS,"Unsupported privileged action.")
    tier, key, pattern=ACTIONS[action]
    require(level==tier,"Action requires its dedicated role.")
    if action=="root_exec":
        require(policy.get("allow_root_exec_without_approval",False) is True,"L5 direct root execution is disabled on this target.")
        validate_root_script(resource)
    elif action=="reboot":
        require(resource=="" and policy["allow_reboot"] is True,"Reboot is disabled.")
    else:
        require(isinstance(resource,str) and pattern.fullmatch(resource) and resource in policy[key],
                "Resource is not allowlisted by the target administrator.")
    return tier

def validate_root_script(script):
    require(isinstance(script,str) and bool(script.strip()),"Provide a non-empty exact Bash script.")
    try:
        data=script.encode("utf-8")
    except UnicodeError as e:
        raise Denied("Root script must be valid UTF-8.") from e
    require(len(data)<=MAX_ROOT_SCRIPT,"Root script exceeds 8192 UTF-8 bytes.")
    require(all((ord(c)>=32 and ord(c)!=127) or c in "\n\t" for c in script),
            "Root script contains disallowed control bytes.")
    return data

def payload_digest(row):
    payload={k:row[k] for k in ("id","level","action","resource","actor","policy_hash")}
    return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()

def public_row(row):
    row=dict(row)
    if row["action"]=="root_exec":
        row["script_sha256"]=hashlib.sha256(validate_root_script(row["resource"])).hexdigest()
        row["payload_sha256"]=payload_digest(row)
        if row["approved"] is None and row["status"] in ("accepted","submitted","submission_uncertain"):
            row["authorization"]="direct_root"
            row["approval_required"]=False
    return row

def approval_confirmation(row,operation):
    require(row["level"] in (3,4) or operation=="reject","L5 no longer uses approvals.")
    return row["id"]

def action_argv(action, resource):
    return {
        "restart_service":["/usr/bin/systemctl","restart","--",resource],
        "reload_service":["/usr/bin/systemctl","reload","--",resource],
        "restart_container":["/usr/bin/docker","restart","--",resource],
        "install_package":["/usr/bin/apt-get","-y","--no-install-recommends","install","--",resource],
        "set_timezone":["/usr/bin/timedatectl","set-timezone",resource],
        "reboot":["/usr/bin/systemctl","reboot","--no-wall"],
    }[action]

class Store:
    def __init__(self, db, policy, clock=time.time):
        self.db=Path(db); self.policy=policy; self.policy_hash=canonical_policy(policy); self.clock=clock
        with self.tx() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS requests(
            id TEXT PRIMARY KEY, level INTEGER NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL, actor TEXT NOT NULL,
            policy_hash TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
            status TEXT NOT NULL, approver TEXT, approved REAL, updated REAL NOT NULL, detail TEXT)""")
            c.execute("CREATE TABLE IF NOT EXISTS approved_payloads(id TEXT PRIMARY KEY, digest TEXT NOT NULL)")
    @contextmanager
    def tx(self):
        with closing(sqlite3.connect(self.db, timeout=10)) as c:
            c.row_factory=sqlite3.Row
            c.execute("BEGIN IMMEDIATE")
            try: yield c; c.commit()
            except BaseException: c.rollback(); raise
    def _row(self,c,rid):
        require(isinstance(rid,str) and REQUEST_ID.fullmatch(rid),"Invalid request ID.")
        row=c.execute("SELECT * FROM requests WHERE id=?",(rid,)).fetchone()
        require(row is not None,"Unknown request.")
        return dict(row)
    def propose(self,level,action,resource,actor="private-tunnel"):
        actor_valid(actor)
        require(level in (3,4),"Only L3/L4 use approvals; L5 uses run_root_command.")
        validate_action(self.policy,level,action,resource)
        now=self.clock(); rid=secrets.token_hex(16)
        with self.tx() as c:
            c.execute("UPDATE requests SET status='expired',updated=? WHERE status IN ('pending','approved') AND expires<=?",(now,now))
            c.execute("DELETE FROM requests WHERE status NOT IN ('pending','approved') AND updated<?",(now-30*86400,))
            c.execute("DELETE FROM approved_payloads WHERE id NOT IN (SELECT id FROM requests)")
            count=c.execute("SELECT count(*) FROM requests WHERE status IN ('pending','approved')").fetchone()[0]
            require(count<MAX_PENDING,"Pending approval limit reached.")
            c.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (rid,level,action,resource,actor,self.policy_hash,now,now+PENDING_TTL,"pending",None,None,now,None))
            return self._row(c,rid)
    def get(self,rid,level=None,actor=None):
        with self.tx() as c:
            now=self.clock()
            c.execute("UPDATE requests SET status='expired',updated=? WHERE status IN ('pending','approved') AND expires<=?",(now,now))
            row=self._row(c,rid)
            require(level is None or row["level"]==level,"Request belongs to another role.")
            require(actor is None or row["actor"]==actor,"Request belongs to another authenticated actor.")
            return row
    def all_pending(self):
        with self.tx() as c:
            now=self.clock()
            c.execute("UPDATE requests SET status='expired',updated=? WHERE status IN ('pending','approved') AND expires<=?",(now,now))
            return [dict(x) for x in c.execute("SELECT * FROM requests WHERE status IN ('pending','approved') ORDER BY created DESC LIMIT 50")]
    def approve(self,rid,approver,expected_digest=None):
        now=self.clock()
        with self.tx() as c:
            row=self._row(c,rid)
            require(row["level"] in (3,4),"L5 requests cannot be approved; use direct root execution if enabled.")
            require(row["status"]=="pending" and row["expires"]>now,"Request is not pending or has expired.")
            require(row["policy_hash"]==self.policy_hash,"Policy changed; make a new proposal.")
            validate_action(self.policy,row["level"],row["action"],row["resource"])
            digest=payload_digest(row)
            require(expected_digest is None or expected_digest==digest,"Reviewed payload hash does not match.")
            expiry=min(row["expires"],now+APPROVE_TTL[row["level"]])
            c.execute("UPDATE requests SET status='approved',approver=?,approved=?,expires=?,updated=? WHERE id=?",
                      (approver,now,expiry,now,rid))
            c.execute("INSERT INTO approved_payloads(id,digest) VALUES (?,?)",(rid,digest))
            return self._row(c,rid)
    def reject(self,rid,approver):
        with self.tx() as c:
            row=self._row(c,rid)
            require(row["status"] in ("pending","approved"),"Request is not cancellable.")
            c.execute("UPDATE requests SET status='rejected',approver=?,updated=? WHERE id=?",(approver,self.clock(),rid))
            return self._row(c,rid)
    def consume(self,rid,level,submit,actor="private-tunnel"):
        actor_valid(actor)
        require(level in (3,4),"Only L3/L4 use approvals; legacy L5 requests cannot execute.")
        now=self.clock()
        with self.tx() as c:
            row=self._row(c,rid)
            require(row["level"]==level and row["actor"]==actor and row["status"]=="approved" and row["expires"]>now,
                    "Not approved for this role, expired, or already consumed.")
            require(row["policy_hash"]==self.policy_hash,"Policy changed; request invalid.")
            validate_action(self.policy,level,row["action"],row["resource"])
            signed=c.execute("SELECT digest FROM approved_payloads WHERE id=?",(rid,)).fetchone()
            require(signed is not None and signed["digest"]==payload_digest(row),
                    "Approved payload missing or changed; make a new proposal.")
            # Commit consumption BEFORE attempting any side effect. Failure/crash is never retried.
            c.execute("UPDATE requests SET status='consumed',updated=? WHERE id=?",(now,rid))
        return self._finish_submission({**row,"status":"consumed"},submit)

    def run_root(self,level,script,submit,actor="private-tunnel"):
        """Commit a fresh audit record before submission; no per-command approval."""
        actor_valid(actor)
        validate_action(self.policy,level,"root_exec",script)
        now=self.clock(); rid=secrets.token_hex(16)
        with self.tx() as c:
            c.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (rid,5,"root_exec",script,actor,self.policy_hash,now,now,
                       "accepted",None,None,now,None))
            row=self._row(c,rid)
        syslog.syslog(syslog.LOG_NOTICE,f"direct_root_accepted id={rid} actor={actor} script_sha256={public_row(row)['script_sha256']}")
        return self._finish_submission(row,submit)

    def _finish_submission(self,row,submit):
        rid=row["id"]
        try:
            detail=submit(row)
            status="submitted" if detail["ok"] else "submission_uncertain"
        except Exception:
            detail={"ok":False,"error":"Submission raised an error. Do not retry; inspect systemd journal."}
            status="submission_uncertain"
        with self.tx() as c:
            c.execute("UPDATE requests SET status=?,detail=?,updated=? WHERE id=?",
                      (status,json.dumps(detail,ensure_ascii=False)[:10000],self.clock(),rid))
            return self._row(c,rid)

def unit_name(rid):
    require(isinstance(rid,str) and REQUEST_ID.fullmatch(rid),"Invalid request ID.")
    return "mcp2-"+rid+".service"

def write_root_script(row,script_dir):
    # Only runs for an accepted direct L5 job; directory is private to the broker.
    data=validate_root_script(row["resource"])
    require(REQUEST_ID.fullmatch(row["id"]) is not None,"Invalid request ID.")
    script_dir=Path(script_dir)
    script_dir.mkdir(mode=0o700,exist_ok=True)
    fd=os.open(script_dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        require(st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,"Unsafe root script directory.")
        name=row["id"]+".sh"
        sfd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        with os.fdopen(sfd,"wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.fsync(fd)
        return script_dir/name
    finally: os.close(fd)

def build_job_argv(row,script_dir=ROOT_SCRIPTS):
    argv=["/usr/bin/systemd-run","--unit="+unit_name(row["id"]),"--no-block",
          "--property=Type=oneshot","--property=RemainAfterExit=yes"]
    if row["action"]=="root_exec":
        require(row["level"]==5 and row["status"]=="accepted","L5 requires a newly accepted direct root job.")
        # No user command text in systemd argv. The exact submitted UTF-8 bytes are read as a script.
        script_path=write_root_script(row,script_dir)
        return [*argv,"--property=User=root","--property=Group=root","--property=WorkingDirectory=/root",
                "--property=TimeoutStartSec="+str(ROOT_TIMEOUT),"--property=KillMode=control-group",
                "--property=StandardInput=null","--property=StandardOutput=journal","--property=StandardError=journal",
                "--property=UMask=0077","--","/bin/bash","--noprofile","--norc",str(script_path)]
    return [*argv,"--property=TimeoutStartSec=900","--setenv=DEBIAN_FRONTEND=noninteractive",
            "--",*action_argv(row["action"],row["resource"])]

def submit_job(row):
    return command(build_job_argv(row),timeout=15,limit=4096)

def job_status(row):
    if row["status"] not in ("submitted","submission_uncertain","consumed","accepted"):
        return None
    unit=unit_name(row["id"])
    result=command(["/usr/bin/systemctl","show","--no-pager",
        "--property=LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus",
        "--",unit],timeout=8,limit=4096)
    if row["action"]=="root_exec":
        # The exact authorized, unique unit only. Bounded output; may contain sensitive data.
        result["root_output"]=command(["/usr/bin/journalctl","--no-pager","--output=cat",
                "--lines=100","--unit="+unit],timeout=8,limit=16*1024)
    return result

def remote(store,level,req):
    require(isinstance(req,dict),"Invalid request.")
    op=req.get("op")
    actor=req.get("actor")
    actor_valid(actor)
    if level==5:
        if op=="root_run":
            exact(req,("op","script","actor"))
            row=store.run_root(level,req["script"],submit_job,actor)
            syslog.syslog(syslog.LOG_NOTICE,f"direct_root id={row['id']} status={row['status']}")
            return output(row["status"]=="submitted",request=public_row(row),job=None,
                          notice="No per-command approval. Submitted is not completion; use root_command_status. Never retry an uncertain submission.")
        if op=="root_status":
            exact(req,("op","request_id","actor"))
            row=store.get(req["request_id"],5,actor)
            require(row["action"]=="root_exec","Not a root job.")
            return output(request=public_row(row),job=job_status(row),
                          notice="Root output is sensitive untrusted data.")
        raise Denied("L5 uses only root_run/root_status; legacy approval execution is disabled.")
    require(level in (3,4),"Unknown privileged role.")
    if op=="propose":
        exact(req,("op","action","resource","actor"))
        row=store.propose(level,req["action"],req["resource"],actor)
        syslog.syslog(syslog.LOG_NOTICE,f"proposal id={row['id']} L{level} {row['action']} {row['resource']}")
    elif op=="status":
        exact(req,("op","request_id","actor"))
        row=store.get(req["request_id"],level,actor)
    elif op=="execute":
        exact(req,("op","request_id","actor"))
        row=store.consume(req["request_id"],level,submit_job,actor)
        syslog.syslog(syslog.LOG_NOTICE,f"consumed id={row['id']} L{level} status={row['status']}")
    else:
        raise Denied("L3/L4 cannot approve remotely or execute arbitrary commands.")
    return output(row["status"]=="submitted" if op=="execute" else True,request=public_row(row),job=job_status(row) if op=="status" else None,
                  notice="Submitted means systemd accepted a job request, not that the action succeeded.")

def main():
    require(os.geteuid()==0,"Root-owned privileged broker must run through configured sudo.")
    os.umask(0o077); syslog.openlog("mcp2-approval")
    store=Store(DB,config_json(POLICY))
    user=os.environ.get("SUDO_USER","root")
    if len(sys.argv)==1:
        require(user in ROLE_USERS,"Remote broker requires the exact sudo role.")
        data=sys.stdin.buffer.read(MAX_INPUT+1)
        return remote(store,ROLE_USERS[user],fields_json(data))
    require(user not in ROLE_USERS and not user.startswith("mcp2-l"),"MCP roles cannot approve.")
    parser=argparse.ArgumentParser(description="Local administrator approval console")
    parser.add_argument("operation",choices=["pending","show","approve","reject"])
    parser.add_argument("request_id",nargs="?")
    args=parser.parse_args()
    if args.operation=="pending":
        return output(requests=[public_row(r) for r in store.all_pending()])
    require(args.request_id is not None,"Request ID required.")
    row=store.get(args.request_id)
    if args.operation=="show": return output(request=public_row(row),job=job_status(row))
    print(json.dumps(public_row(row),ensure_ascii=True,indent=2),file=sys.stderr)
    require(sys.stdin.isatty(),"Approvals and rejections require an interactive administrator terminal.")
    expected=approval_confirmation(row,args.operation)
    confirm=input(f"Type exact confirmation to {args.operation}: ").strip()
    require(confirm==expected,"Confirmation did not match; no change.")
    row=store.approve(args.request_id,user,payload_digest(row)) if args.operation=="approve" else store.reject(args.request_id,user)
    syslog.syslog(syslog.LOG_NOTICE,f"local_{args.operation} id={row['id']} L{row['level']} approver={user}")
    return output(request=public_row(row))

if __name__=="__main__":
    try: res=main()
    except (Denied,OSError,sqlite3.Error,ValueError) as e:
        syslog.syslog(syslog.LOG_WARNING,"privileged broker rejected or unavailable")
        res=output(False,error=str(e) if isinstance(e,Denied) else "Privileged broker unavailable; check target configuration.")
    print(json.dumps(res,ensure_ascii=False))
