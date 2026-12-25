"""v2.3 configuration, local transport and installer orchestration regression tests.
All host-changing operations are mocked; no real user, sudo, sshd or systemd modifications.
"""
import json, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE))
import deploy
from common import Denied
from gateway import Gateway, load_settings, ssh_argv

class TransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.conf=self.root/"gateway.json"
        self.data={"targets":{"local":{"address":"127.0.0.1","port":22,"keys":{"1":str(self.root/"local1"),"5":str(self.root/"local5")},"transport":"local"},
                             "remote":{"address":"100.64.0.8","port":2222,"keys":{"1":str(self.root/"remote1"),"5":str(self.root/"remote5")}}},
                   "known_hosts":str(self.root/"known_hosts"),"audit_file":str(self.root/"audit.log"),
                   "private":{"max_level":5,"targets":["local","remote"]},"oauth_subjects":{},"oauth":None}
    def settings(self):
        self.conf.write_text(json.dumps(self.data)); return load_settings(self.conf)
    def test_mixed_local_and_tailnet(self):
        settings=self.settings()
        local=ssh_argv(settings.targets["local"],5,settings.known_hosts)
        remote=ssh_argv(settings.targets["remote"],5,settings.known_hosts)
        self.assertIn("mcp2-l5@127.0.0.1",local)
        self.assertEqual(local[local.index("-b")+1],"127.0.0.1")
        self.assertIn("mcp2-l5@100.64.0.8",remote)
        self.assertNotIn("-b",remote)
        self.assertIn("StrictHostKeyChecking=yes",local)
        self.assertIn("StrictHostKeyChecking=yes",remote)
    def test_loopback_requires_explicit_local(self):
        del self.data["targets"]["local"]["transport"]
        with self.assertRaises(Denied): self.settings()
    def test_local_only_exact_loopback(self):
        for address in ("127.0.0.2","10.0.0.1","100.64.0.1","1.1.1.1","0.0.0.0"):
            self.data["targets"]["local"]["address"]=address
            with self.subTest(address=address),self.assertRaises(Denied): self.settings()
    def test_transport_value_must_be_known(self):
        self.data["targets"]["local"]["transport"]="ssh-anywhere"
        with self.assertRaises(Denied): self.settings()
    def test_tailscale_only_remote(self):
        self.data["targets"]["remote"]["address"]="10.0.0.1"
        self.data["targets"]["remote"]["transport"]="tailscale"
        with self.assertRaises(Denied): self.settings()
    def test_no_cross_target_key_reuse(self):
        self.data["targets"]["remote"]["keys"]["1"]=self.data["targets"]["local"]["keys"]["1"]
        with self.assertRaises(Denied): self.settings()
    def test_local_l5_disallowed_by_lower_profile(self):
        self.data["private"]["max_level"]=1
        g=Gateway(self.settings(),runner=lambda *a,**kw:self.fail("SSH invoked without permission"))
        self.assertFalse(g.invoke("local",5,{"op":"root_run","script":"id -u"})["ok"])
    def test_mixed_root_routing(self):
        calls=[]
        def runner(argv,**kwargs):
            calls.append((argv,json.loads(kwargs["data"])))
            return {"ok":True,"stdout":b'{"ok":true}',"stderr":b"","returncode":0,"timeout":False,"truncated":False}
        g=Gateway(self.settings(),runner=runner)
        for name in ("local","remote"):
            self.assertTrue(g.invoke(name,5,{"op":"root_run","script":"id -u"})["ok"])
        self.assertIn("mcp2-l5@127.0.0.1",calls[0][0])
        self.assertIn("mcp2-l5@100.64.0.8",calls[1][0])
        self.assertEqual(calls[0][1],calls[1][1])

class WizardTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
    def test_local_no_tailscale_or_json_exchange(self):
        keys={"1":"key1","5":"key5"}
        with patch.object(deploy,"fresh"),patch.object(deploy,"pick_profile",return_value=("local",5)),patch.object(deploy,"input_port",return_value=22),patch.object(deploy,"ssh_preflight",return_value="hostkey") as preflight,patch.object(deploy,"packages"),patch.object(deploy,"gateway_install",return_value=keys),patch.object(deploy,"install_roles") as roles,patch.object(deploy,"verify_and_configure") as finalize,patch.object(deploy,"get_ip",side_effect=AssertionError("Tailscale must not be used for local")):
            deploy.local()
            preflight.assert_called_once_with(22,local=True)
            roles.assert_called_once_with(keys,"127.0.0.1",local=True)
            finalize.assert_called_once_with("local","127.0.0.1",22,keys,"hostkey",local=True)
    def test_preflight_failure_no_changes(self):
        with patch.object(deploy,"fresh"),patch.object(deploy,"pick_profile",return_value=("local",1)),patch.object(deploy,"input_port",return_value=22),patch.object(deploy,"ssh_preflight",side_effect=ValueError("bad SSH")),patch.object(deploy,"packages") as packages,patch.object(deploy,"gateway_install") as install:
            with self.assertRaises(ValueError): deploy.local()
            packages.assert_not_called(); install.assert_not_called()
    def test_l5_requires_explicit_install_enable(self):
        with patch("builtins.input",side_effect=["local","5","no"]):
            with self.assertRaises(ValueError): deploy.pick_profile("local")
        with patch("builtins.input",side_effect=["local","5","ENABLE ROOT"]):
            self.assertEqual(deploy.pick_profile("local"),("local",5))
    def test_existing_config_blocks_install(self):
        x=self.root/"config";x.mkdir()
        with self.assertRaises(ValueError): deploy.fresh((x,))
    def test_install_roles_uses_loopback_flag(self):
        with patch.object(deploy,"run") as run:
            deploy.install_roles({"1":"ssh-ed25519 abc"},"127.0.0.1",local=True)
            args=run.call_args.args[0]
            self.assertEqual(args[:5],["bash",deploy.SRC/"install-target.sh","--local","127.0.0.1","1"])
        with patch.object(deploy,"run") as run:
            deploy.install_roles({"1":"ssh-ed25519 abc"},"100.64.0.2")
            self.assertNotIn("--local",run.call_args.args[0])
        with patch.object(deploy,"run") as run:
            with self.assertRaises(ValueError): deploy.install_roles({"1":"key"},"127.0.0.1")
            run.assert_not_called()
    def fake_verify(self,fail=False):
        calls=[]
        def runner(argv,**kwargs):
            calls.append((argv,json.loads(kwargs["input"])))
            req=calls[-1][1]; op=req.get("op")
            if argv[-1]=="id": response={"ok":False,"error":"Forced command"}
            elif op=="health": response={"ok":not fail}
            elif op=="list_files": response={"ok":True,"entries":[]}
            elif op=="read_file": response={"ok":False}
            elif op in ("status","root_status"): response={"ok":False,"error":"Unknown request."}
            else: self.fail("Unexpected execution during installation")
            return subprocess.CompletedProcess(argv,0,json.dumps(response),"")
        return runner,calls
    def test_verify_local_roles_before_enable(self):
        cfg=self.root/"cfg";cfg.mkdir();(cfg/"known_hosts").touch()
        fake,calls=self.fake_verify()
        keys={str(i):"pub"+str(i) for i in range(1,6)}
        with patch.object(deploy,"CFG",cfg),patch.object(deploy,"GATEWAY",self.root/"gw"),patch.object(deploy,"run",side_effect=fake),patch.object(deploy,"enable_root") as enable:
            deploy.verify_and_configure("local","127.0.0.1",22,keys,"ssh-ed25519 abc",local=True)
            enable.assert_called_once_with(keys)
        result=json.loads((cfg/"gateway.json").read_text())
        self.assertEqual(result["targets"]["local"]["transport"],"local")
        self.assertEqual(result["private"]["max_level"],5)
        self.assertTrue(all("-b" in a and "127.0.0.1" in a for a,_ in calls))
        self.assertTrue(any(q.get("op")=="root_status" for _,q in calls))
        self.assertFalse(any(q.get("op")=="root_run" for _,q in calls))
        self.assertEqual((cfg/"known_hosts").read_text(),"127.0.0.1 ssh-ed25519 abc\n")
    def test_failed_health_never_activates_root_or_config(self):
        cfg=self.root/"cfg";cfg.mkdir();(cfg/"known_hosts").touch()
        fake,_=self.fake_verify(True)
        with patch.object(deploy,"CFG",cfg),patch.object(deploy,"GATEWAY",self.root/"gw"),patch.object(deploy,"run",side_effect=fake),patch.object(deploy,"enable_root") as enable:
            with self.assertRaises(ValueError): deploy.verify_and_configure("local","127.0.0.1",22,{"1":"pub","5":"pub5"},"ssh-ed25519 abc",local=True)
            enable.assert_not_called()
        self.assertFalse((cfg/"gateway.json").exists())
        self.assertEqual((cfg/"known_hosts").read_text(),"")
    def test_verify_remote_remains_tailnet_only(self):
        cfg=self.root/"cfg";cfg.mkdir();(cfg/"known_hosts").touch()
        fake,calls=self.fake_verify()
        with patch.object(deploy,"CFG",cfg),patch.object(deploy,"GATEWAY",self.root/"gw"),patch.object(deploy,"run",side_effect=fake),patch.object(deploy,"enable_root") as enable:
            deploy.verify_and_configure("remote","100.64.0.2",2222,{"1":"pub"},"ssh-ed25519 abc")
            enable.assert_not_called()
        self.assertTrue(all("-b" not in a for a,_ in calls))
        self.assertEqual((cfg/"known_hosts").read_text(),"[100.64.0.2]:2222 ssh-ed25519 abc\n")

if __name__=="__main__":unittest.main()
