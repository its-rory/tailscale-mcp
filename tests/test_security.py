import asyncio, hashlib, json, os, subprocess, sys, tempfile, threading, unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import httpx
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE))
from common import Denied, fields_json, bounded_exec, path_parts
from workspace import Workspace
from approvals import Store, action_argv, remote, payload_digest, build_job_argv, approval_confirmation, public_row, job_status
from target import dispatch, sandbox_argv
from gateway import Gateway, load_settings, make_server
from oauth_support import IntrospectionVerifier
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings

def policy():
    return {"services":["nginx.service"],"containers":["web"],"packages":["curl"],
            "timezones":["Asia/Shanghai"],"allow_reboot":False}

class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)

class WorkspaceTests(TempCase):
    def setUp(self):
        super().setUp()
        self.ws=Workspace(self.root)
    def test_create_read_compare_replace(self):
        result=self.ws.write("app.py","print('a')\n","new")
        self.assertEqual(self.ws.read("app.py")["sha256"],result["sha256"])
        new=self.ws.write("app.py","print('b')\n",result["sha256"])
        self.assertNotEqual(result["sha256"],new["sha256"])
        with self.assertRaises(Denied): self.ws.write("app.py","overwrite","new")
        with self.assertRaises(Denied): self.ws.write("app.py","stale",result["sha256"])
    def test_hidden_absolute_traversal(self):
        for p in ("../passwd","/etc/passwd",".env","foo/../bar","foo/.git/config","foo//bar","foo;id","foo\\bar"):
            with self.subTest(path=p),self.assertRaises(Denied):
                self.ws.read(p)
    def test_symlink_and_hardlink(self):
        outside=self.root/"secret"
        outside.write_text("secret")
        (self.root/"sym").symlink_to(outside)
        (self.root/"dirsym").symlink_to(self.root.parent,target_is_directory=True)
        os.link(outside,self.root/"hard")
        for p in ("sym","dirsym/secret","hard","secret"):
            with self.subTest(path=p),self.assertRaises((Denied,OSError)):
                self.ws.read(p)
        with self.assertRaises((Denied,OSError)):
            self.ws.write("sym","oops","new")
    def test_limits_and_list(self):
        self.ws.mkdir("src")
        self.ws.write("src/a.txt","abc","new")
        (self.root/".env").write_text("secret")
        self.assertEqual([x["name"] for x in self.ws.list("")["entries"]],["src"])
        with self.assertRaises(Denied): self.ws.write("huge","x"*65537,"new")
    def test_concurrent_writes(self):
        sha=self.ws.write("f","init","new")["sha256"]
        def attempt(value):
            try: return self.ws.write("f",value,sha)["ok"]
            except Denied: return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt,["a","b"])),1)

class ApprovalTests(TempCase):
    def setUp(self):
        super().setUp()
        self.now=1000000
        self.store=Store(self.root/"req.db",policy(),lambda:self.now)
        self.calls=[]
    def submit(self,row):
        self.calls.append(row)
        return {"ok":True,"stdout":"queued"}
    def test_unapproved_and_replay(self):
        req=self.store.propose(3,"restart_service","nginx.service")
        with self.assertRaises(Denied): self.store.consume(req["id"],3,self.submit)
        self.store.approve(req["id"],"admin")
        with self.assertRaises(Denied): self.store.consume(req["id"],4,self.submit)
        self.assertEqual(self.store.consume(req["id"],3,self.submit)["status"],"submitted")
        with self.assertRaises(Denied): self.store.consume(req["id"],3,self.submit)
        self.assertEqual(len(self.calls),1)
    def test_double_consume_atomic(self):
        req=self.store.propose(3,"restart_service","nginx.service")
        self.store.approve(req["id"],"admin")
        def attempt(_):
            try: return self.store.consume(req["id"],3,self.submit)["status"]=="submitted"
            except Denied: return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt,range(2))),1)
        self.assertEqual(len(self.calls),1)
    def test_expiration(self):
        req=self.store.propose(4,"set_timezone","Asia/Shanghai")
        self.store.approve(req["id"],"admin")
        self.now+=91
        with self.assertRaises(Denied): self.store.consume(req["id"],4,self.submit)
        self.assertEqual(self.store.get(req["id"])["status"],"expired")
    def test_actor_binding(self):
        req=self.store.propose(3,"restart_service","nginx.service","a"*16)
        self.store.approve(req["id"],"admin")
        with self.assertRaises(Denied):self.store.get(req["id"],3,"b"*16)
        with self.assertRaises(Denied):self.store.consume(req["id"],3,self.submit,"b"*16)
        self.assertEqual(self.store.consume(req["id"],3,self.submit,"a"*16)["status"],"submitted")
    def test_policy_change_refuses(self):
        req=self.store.propose(3,"restart_service","nginx.service")
        self.store.approve(req["id"],"admin")
        changed=policy();changed["services"].append("ssh.service")
        other=Store(self.root/"req.db",changed,lambda:self.now)
        with self.assertRaises(Denied): other.consume(req["id"],3,self.submit)
    def test_forbidden_action_and_injection(self):
        for lvl,act,res in [(3,"restart_service","nginx.service;id"),(3,"restart_service","ssh.service"),
                            (3,"reboot",""),(4,"reboot",""),(3,"shell","id"),(4,"install_package","curl")]:
            with self.subTest(act=act,res=res),self.assertRaises(Denied): self.store.propose(lvl,act,res)
    def test_remote_cannot_approve(self):
        with self.assertRaises(Denied): remote(self.store,3,{"op":"approve","request_id":"0"*32,"actor":"private-tunnel"})
    def test_rejected_and_submission_failure_consumed(self):
        a=self.store.propose(3,"restart_service","nginx.service");self.store.reject(a["id"],"admin")
        with self.assertRaises(Denied):self.store.approve(a["id"],"admin")
        b=self.store.propose(3,"restart_service","nginx.service"); self.store.approve(b["id"],"admin")
        row=self.store.consume(b["id"],3,lambda _: {"ok":False})
        self.assertEqual(row["status"],"submission_uncertain")
        with self.assertRaises(Denied):self.store.consume(b["id"],3,self.submit)
    def test_fixed_commands(self):
        self.assertEqual(action_argv("restart_service","nginx.service"),["/usr/bin/systemctl","restart","--","nginx.service"])
        self.assertNotIn("/bin/sh",action_argv("install_package","curl"))

class DirectRootTests(TempCase):
    def setUp(self):
        super().setUp()
        self.now=1000
        self.policy={**policy(),"allow_root_exec_without_approval":True}
        self.store=Store(self.root/"root.db",self.policy,lambda:self.now)
        self.calls=[]
    def submit(self,row):
        self.calls.append(row)
        self.assertEqual(row["status"],"accepted")
        self.assertIsNone(row["approver"])
        self.assertIsNone(row["approved"])
        # Audit entry committed before submission.
        self.assertEqual(self.store.get(row["id"])["status"],"accepted")
        return {"ok":True,"stdout":"queued"}
    def test_direct_root_no_approval(self):
        with patch("approvals.submit_job",side_effect=self.submit):
            res=remote(self.store,5,{"op":"root_run","script":"id -u","actor":"a"*16})
        self.assertTrue(res["ok"])
        self.assertEqual(res["request"]["status"],"submitted")
        self.assertFalse(res["request"]["approval_required"])
        self.assertEqual(len(self.calls),1)
        with self.store.tx() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM approved_payloads").fetchone()[0],0)
    def test_root_disabled_default_legacy_and_explicit_false(self):
        for cfg in (policy(),{**policy(),"allow_root_exec":True},
                    {**self.policy,"allow_root_exec_without_approval":False}):
            other=Store(self.root/"off.db",cfg)
            with self.assertRaises(Denied):other.run_root(5,"id -u",self.submit)
        with self.assertRaises(Denied):Store(self.root/"bad.db",{**policy(),"allow_root_exec_without_approval":"true"})
        self.assertFalse(self.calls)
    def test_lower_roles_cannot_direct_root(self):
        for level in (1,2,3,4):
            with self.assertRaises(Denied):self.store.run_root(level,"id -u",self.submit)
            with self.assertRaises(Denied):remote(self.store,level,{"op":"root_run","script":"id -u","actor":"a"*16})
            with self.assertRaises(Denied):dispatch({"op":"root_run","script":"id -u"},level,self.root)
        self.assertFalse(self.calls)
    def test_l5_legacy_protocol_denied(self):
        for op in ("propose","approve","execute","status"):
            with self.assertRaises(Denied):remote(self.store,5,{"op":op,"actor":"a"*16})
            with self.assertRaises(Denied):dispatch({"op":op},5,self.root)
        with self.assertRaises(Denied):self.store.propose(5,"root_exec","id -u")
        with self.assertRaises(Denied):self.store.consume("a"*32,5,self.submit)
        self.assertFalse(self.calls)
    def test_legacy_approval_cannot_be_executed(self):
        rid="a"*32
        with self.store.tx() as c:
            c.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (rid,5,"root_exec","id -u","a"*16,self.store.policy_hash,1000,1100,"approved","admin",1000,1000,None))
        with self.assertRaises(Denied):self.store.consume(rid,5,self.submit,"a"*16)
        with self.assertRaises(Denied):self.store.approve(rid,"admin")
        with self.assertRaises(Denied):build_job_argv({**self.store.get(rid),"status":"consumed"},self.root/"scripts")
        self.assertFalse(self.calls)
    def test_root_job_argv_and_exact_script(self):
        script='printf "%s" "$HOME"\nid -u\n'
        def mock(row):
            argv=build_job_argv(row,self.root/"scripts")
            scriptpath=self.root/"scripts"/(row["id"]+".sh")
            self.assertEqual(scriptpath.read_bytes(),script.encode())
            self.assertEqual(scriptpath.stat().st_mode & 0o777,0o600)
            self.assertEqual(argv[-4:],["/bin/bash","--noprofile","--norc",str(scriptpath)])
            self.assertIn("--property=User=root",argv)
            self.assertIn("--property=Group=root",argv)
            self.assertNotIn(script,argv)
            self.assertFalse(any("ProtectSystem" in a or "NoNewPrivileges" in a for a in argv))
            self.assertEqual(public_row(row)["script_sha256"],hashlib.sha256(script.encode()).hexdigest())
            return self.submit(row)
        self.assertEqual(self.store.run_root(5,script,mock,"a"*16)["status"],"submitted")
    def test_input_transport_limits(self):
        for script in ("", "id\x00oops", "id\x1boops", "a"*8193, "中"*3000):
            with self.assertRaises(Denied):self.store.run_root(5,script,self.submit)
        self.assertFalse(self.calls)
    def test_root_output_scoped_and_bounded(self):
        row=self.store.run_root(5,"id -u",self.submit,"a"*16)
        req={"op":"root_status","request_id":row["id"],"actor":"a"*16}
        with patch("approvals.command",return_value={"ok":True,"stdout":"0","stderr":""}) as command:
            with self.assertRaises(Denied):remote(self.store,5,{**req,"actor":"b"*16})
            with self.assertRaises(Denied):remote(self.store,3,{"op":"status","request_id":row["id"],"actor":"a"*16})
            command.assert_not_called()
            result=remote(self.store,5,req)
            unit="mcp2-"+row["id"]+".service"
            self.assertEqual(result["job"]["root_output"]["stdout"],"0")
            self.assertEqual(command.call_count,2)
            self.assertIn("--unit="+unit,command.call_args_list[1].args[0])
            self.assertEqual(command.call_args_list[1].kwargs["limit"],16*1024)
    def test_uncertain_submission_not_retried(self):
        row=self.store.run_root(5,"id -u",lambda _:{"ok":False},"a"*16)
        self.assertEqual(row["status"],"submission_uncertain")
        with self.assertRaises(Denied):self.store.consume(row["id"],5,self.submit,"a"*16)
        self.assertFalse(self.calls)
    def test_multiple_commands_without_approval(self):
        a=self.store.run_root(5,"id -u",self.submit,"a"*16)
        b=self.store.run_root(5,"id -g",self.submit,"a"*16)
        self.assertNotEqual(a["id"],b["id"])
        self.assertEqual(len(self.calls),2)
    def test_disable_blocks_further_commands(self):
        self.store.run_root(5,"id -u",self.submit)
        other=Store(self.root/"root.db",{**self.policy,"allow_root_exec_without_approval":False})
        with self.assertRaises(Denied):other.run_root(5,"id -u",self.submit)
        self.assertEqual(len(self.calls),1)

class TargetTests(TempCase):
    def test_target_role_separation(self):
        for req,level in [({"op":"read_file","path":"a"},1),({"op":"propose","action":"reboot","resource":""},2),
                          ({"op":"write_file","path":"a","content":"x","expected_sha256":"new"},3),
                          ({"op":"approve"},4)]:
            with self.assertRaises(Denied):dispatch(req,level,self.root)
    def test_shell_protocol_validation(self):
        with self.assertRaises(Denied):fields_json(b'{"op":"health","op":"exec"}')
        with self.assertRaises(Denied):dispatch({"op":"health;id"},1,self.root)
        with self.assertRaises(Denied):dispatch({"op":"health","command":"id"},1,self.root)
    def test_sandbox_no_arbitrary_command(self):
        with self.assertRaises(Denied):sandbox_argv("bash -c id",self.root)
        if Path("/usr/bin/bwrap").is_file():
            argv=sandbox_argv("git_status",self.root)
            self.assertIn("--unshare-all",argv);self.assertIn("--clearenv",argv)
            self.assertIn("--ro-bind",argv);self.assertNotIn("--bind",argv)
    def test_bounded_transport(self):
        r=bounded_exec([sys.executable,"-c","import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())"],data=b"x"*100000,limit=110000)
        self.assertTrue(r["ok"]);self.assertEqual(len(r["stdout"]),100000)
        r=bounded_exec([sys.executable,"-c","print('x'*10000)"],limit=100)
        self.assertTrue(r["truncated"]);self.assertEqual(len(r["stdout"]),100)
        r=bounded_exec([sys.executable,"-c","import time;time.sleep(3)"],timeout=.1)
        self.assertTrue(r["timeout"])

class GatewayTests(TempCase):
    def setUp(self):
        super().setUp()
        self.conf=self.root/"gateway.json"
        self.data={"targets":{"vps":{"address":"100.64.1.2","port":22,"keys":{str(i):str(self.root/f"k{i}") for i in range(1,6)}}},
                   "known_hosts":str(self.root/"hosts"),"audit_file":str(self.root/"audit"),
                   "private":{"max_level":1,"targets":["vps"]},
                   "oauth_subjects":{"alice":{"max_level":2,"targets":["vps"]}},"oauth":None}
        self.conf.write_text(json.dumps(self.data));self.calls=[]
        def fake(argv,**kwargs):
            self.calls.append((argv,kwargs))
            return {"ok":True,"stdout":b'{"ok":true}',"stderr":b"","returncode":0,"timeout":False,"truncated":False}
        self.runner=fake
        self.settings=load_settings(self.conf)
    def test_default_private_role_and_unknown_host(self):
        g=Gateway(self.settings,runner=self.runner)
        self.assertTrue(g.invoke("vps",1,{"op":"health"})["ok"])
        self.assertIn("mcp2-l1@100.64.1.2",self.calls[0][0])
        self.assertIn("StrictHostKeyChecking=yes",self.calls[0][0])
        self.assertFalse(g.invoke("vps",2,{"op":"read_file"})["ok"])
        self.assertFalse(g.invoke("public",1,{"op":"health"})["ok"])
        self.assertEqual(len(self.calls),1)
    def test_oauth_subject_and_scopes(self):
        token=AccessToken(token="secret",subject="alice",client_id="client",scopes=["mcp:l1","mcp:l2"])
        g=Gateway(self.settings,mode="oauth-http",runner=self.runner,token_getter=lambda:token)
        self.assertTrue(g.invoke("vps",2,{"op":"read_file"})["ok"])
        self.assertFalse(g.invoke("vps",3,{"op":"propose"})["ok"])
        token.scopes=["mcp:l1"]
        self.assertFalse(g.invoke("vps",2,{"op":"read_file"})["ok"])
        token.subject="bob"
        self.assertFalse(g.invoke("vps",1,{"op":"health"})["ok"])
        self.assertNotIn("secret",(self.root/"audit").read_text())

    def test_l5_scope_and_independent_key(self):
        self.data["private"]["max_level"]=5
        self.data["oauth_subjects"]["alice"]["max_level"]=5
        self.conf.write_text(json.dumps(self.data))
        settings=load_settings(self.conf)
        req={"op":"root_run","script":"id -u"}
        low=AccessToken(token="secret",subject="alice",client_id="client",scopes=["mcp:l1","mcp:l4"])
        gw=Gateway(settings,mode="oauth-http",runner=self.runner,token_getter=lambda:low)
        self.assertFalse(gw.invoke("vps",5,req)["ok"])
        low.scopes=["mcp:l1","mcp:l5"]
        self.assertTrue(gw.invoke("vps",5,req)["ok"])
        argv,kwargs=self.calls[0]
        self.assertIn("mcp2-l5@100.64.1.2",argv)
        self.assertIn(str(self.root/"k5"),argv)
        self.assertEqual(json.loads(kwargs["data"])["script"],"id -u")
        self.assertNotIn("id -u",argv)
    def test_mock_gateway_target_root_roundtrip(self):
        self.data["private"]["max_level"]=5
        self.conf.write_text(json.dumps(self.data))
        store=Store(self.root/"broker.db",{**policy(),"allow_root_exec_without_approval":True})
        submitted=[]
        def submit(row):
            submitted.append(row)
            return {"ok":True}
        def sudo_runner(argv,**kwargs):
            self.assertEqual(argv,["/usr/bin/sudo","-n","--","/usr/local/libexec/tailscale-mcp-v2/approvals.py"])
            result=remote(store,5,json.loads(kwargs["data"]))
            return {"ok":True,"stdout":json.dumps(result).encode()}
        def ssh_runner(argv,**kwargs):
            self.assertIn("mcp2-l5@100.64.1.2",argv)
            with patch("target.bounded_exec",side_effect=sudo_runner):
                result=dispatch(json.loads(kwargs["data"]),5,self.root)
            return {"ok":True,"stdout":json.dumps(result).encode()}
        gw=Gateway(load_settings(self.conf),runner=ssh_runner)
        with patch("approvals.submit_job",side_effect=submit):
            res=gw.invoke("vps",5,{"op":"root_run","script":"id -u"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["request"]["status"],"submitted")
        self.assertEqual(res["request"]["resource"],"id -u")
        self.assertFalse(res["request"]["approval_required"])
        self.assertEqual(len(submitted),1)
        self.assertIn(res["request"]["id"],(self.root/"audit").read_text())
    def test_l5_requires_target_specific_key_and_profile(self):
        self.data["private"]["max_level"]=5
        del self.data["targets"]["vps"]["keys"]["5"]
        self.conf.write_text(json.dumps(self.data))
        gw=Gateway(load_settings(self.conf),runner=self.runner)
        self.assertFalse(gw.invoke("vps",5,{"op":"root_run","script":"id -u"})["ok"])
        self.assertFalse(self.calls)
    def test_reject_public_and_reused_keys(self):
        self.data["targets"]["vps"]["address"]="1.1.1.1";self.conf.write_text(json.dumps(self.data))
        with self.assertRaises(Denied):load_settings(self.conf)
        self.data["targets"]["vps"]["address"]="100.64.1.2"
        self.data["targets"]["vps"]["keys"]["2"]=self.data["targets"]["vps"]["keys"]["1"];self.conf.write_text(json.dumps(self.data))
        with self.assertRaises(Denied):load_settings(self.conf)
    def test_real_stdio_mcp(self):
        async def run():
            params=StdioServerParameters(command=sys.executable,args=[str(BASE/"gateway.py"),"--config",str(self.conf)])
            async with stdio_client(params) as (rd,wr), ClientSession(rd,wr) as session:
                await session.initialize()
                tools=await session.list_tools()
                self.assertEqual(len(tools.tools),15)
                self.assertIn("run_root_command",[t.name for t in tools.tools])
                self.assertIn("root_command_status",[t.name for t in tools.tools])
                self.assertNotIn("propose_root_command",[t.name for t in tools.tools])
                response=await session.call_tool("list_servers",{})
                self.assertIn("vps",str(response.content))
                response=await session.call_tool("write_file",{"server":"vps","path":"x","content":"x","expected_sha256":"new"})
                self.assertIn("insufficient",str(response.content))
                response=await session.call_tool("propose_operation",{"server":"vps","action":"shell"})
                self.assertIn("Unsupported",str(response.content))
                response=await session.call_tool("run_root_command",{"server":"vps","script":"id -u"})
                self.assertIn("insufficient",str(response.content))
        asyncio.run(run())
    def test_http_requires_bearer(self):
        async def run():
            auth=AuthSettings(issuer_url="https://idp.example.com",resource_server_url="https://mcp.example.com/mcp",required_scopes=["mcp:l1"])
            class Reject:
                async def verify_token(self,token):return None
            gw=Gateway(self.settings,mode="oauth-http",runner=self.runner)
            mcp=make_server(gw,auth=auth,token_verifier=Reject(),stateless_http=True)
            app=mcp.streamable_http_app()
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="http://127.0.0.1:8000") as c:
                    r=await c.post("/mcp",json={"jsonrpc":"2.0","id":1,"method":"tools/list"},headers={"Accept":"application/json, text/event-stream"})
                    self.assertEqual(r.status_code,401,r.text)
                    r=await c.get("/.well-known/oauth-protected-resource/mcp")
                    self.assertEqual(r.status_code,200,r.text)
        asyncio.run(run())

    def test_http_authenticated_calls_scope_enforced(self):
        async def run():
            auth=AuthSettings(issuer_url="https://idp.example.com",resource_server_url="https://mcp.example.com/mcp",required_scopes=["mcp:l1"])
            class Verify:
                async def verify_token(self,token):
                    if token!="test-token":return None
                    return AccessToken(token=token,client_id="chat",subject="alice",scopes=["mcp:l1"],resource="https://mcp.example.com/mcp")
            gw=Gateway(self.settings,mode="oauth-http",runner=self.runner)
            app=make_server(gw,auth=auth,token_verifier=Verify(),stateless_http=True).streamable_http_app()
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="http://127.0.0.1:8000") as c:
                    headers={"Accept":"application/json, text/event-stream","Authorization":"Bearer test-token"}
                    r=await c.post("/mcp",headers=headers,json={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_servers","arguments":{}}})
                    self.assertEqual(r.status_code,200,r.text);self.assertIn("vps",r.text)
                    r=await c.post("/mcp",headers=headers,json={"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"server":"vps","path":"x"}}})
                    self.assertEqual(r.status_code,200,r.text);self.assertIn("insufficient",r.text)
                    self.assertEqual(self.calls,[])
        asyncio.run(run())

class OAuthTests(unittest.TestCase):
    def test_introspection_checks_claims_and_fail_closed(self):
        cfg={"issuer":"https://idp.example.com","resource":"https://mcp.example.com/mcp","introspection_url":"https://idp.example.com/introspect",
             "introspection_client_id":"gateway","secret_file":"/secret","allowed_hosts":["mcp.example.com"]}
        good={"active":True,"iss":cfg["issuer"],"aud":cfg["resource"],"sub":"alice","client_id":"chat","exp":1010,"scope":"mcp:l1 mcp:l2","token_type":"Bearer","token_use":"access"}
        async def run():
            for change in ({},{"active":False},{"aud":"https://wrong.example.com"},{"sub":"bob"},{"exp":1000},{"scope":"mcp:l2"},{"token_use":"refresh"},{"iss":"https://wrong.example.com"}):
                data={**good,**change}
                def response(request):
                    return httpx.Response(200,json=data)
                v=IntrospectionVerifier(cfg,{"alice":1},"secret",clock=lambda:1000,transport=httpx.MockTransport(response))
                result=await v.verify_token("token")
                self.assertEqual(result is not None,not bool(change),change)
        asyncio.run(run())
if __name__=="__main__":unittest.main()
