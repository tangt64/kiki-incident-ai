import hashlib
import json
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

probe = runpy.run_path(str(Path(__file__).resolve().parents[1]/"cmd/server/target_probe.py"))["probe"]


class TargetProbe(unittest.TestCase):
    def test_correlate(self):
        cid = "b"*64
        msg = "service failed /secret"
        row = dict(MESSAGE=msg, _SYSTEMD_UNIT="session-8.scope", _COMM="worker", CONTAINER_ID_FULL=cid)
        req = dict(at=99999, hash=hashlib.sha256(msg.encode()).hexdigest(), scope="session-8.scope")

        def read(*args):
            self.assertNotIn("secret", " ".join(args))
            return {"ps":"worker app.service", "systemctl":"Id=app.service\nRequires=db.service\nActiveState=active\n\nId=db.service\nActiveState=failed",
                    "journalctl":json.dumps(row), "podman":cid+" myapp running", "docker":""}[args[0]]

        with patch.dict(probe.__globals__, read=read), patch("shutil.which",return_value=True):
            ok, other, mismatch = probe([req,dict(req,scope="session-9.scope"),dict(req,hash="bad")])
        self.assertEqual(ok["deps"],["db.service"])
        self.assertEqual(ok["states"],["app.service=active"])
        self.assertEqual(ok["containers"],["myapp"])
        for result in [other,mismatch]:
            self.assertEqual(result["matches"],0)
            self.assertFalse(result["containers"] or result["processes"])
        self.assertNotIn("secret",json.dumps(ok))

    def test_missing(self):
        with patch.dict(probe.__globals__,read=lambda *args:None):
            result=probe([dict(at=10000,hash="bad",scope="")])[0]
        self.assertFalse(any(v for k,v in result.items() if k!="boot"))



class FunctionalChecks(unittest.TestCase):
    def setUp(self):
        self.mod = probe.__globals__
        self.check = self.mod["functional"]

    def test_coredump_exact_unit(self):
        unit = "systemd-coredump@1-3-0.service"
        raw = json.dumps(dict(_SYSTEMD_UNIT=unit, COREDUMP_COMM="example", COREDUMP_SIGNAL="11"))
        with patch.dict(self.mod, read=lambda *args: raw):
            self.assertIn("example", self.check(dict(unit=unit, at=10), {}))
            self.assertNotIn("example", self.check(dict(unit=unit+"x", at=10), {}))

    def test_dnf_oneshot(self):
        props = "ActiveState=inactive\nResult=success\nExecMainStatus=0\nExecMainStartTimestamp=Wed 2026-01-07 00:00:00 UTC\nExecMainExitTimestamp=Wed 2026-01-07 00:00:10 UTC"
        def read(*args):
            if args[0]=="journalctl":
                return "listed more than once"
            return props if args[1]=="show" else "active"
        with patch.dict(self.mod, read=read):
            self.assertIn("중복", self.mod["cache_check"](10))
            self.assertNotIn("정상 종료", self.mod["cache_check"](9999999999))
            props = props.replace("Status=0", "Status=1")
            self.assertNotIn("정상 종료", self.mod["cache_check"](10))

    def test_container_identity(self):
        name="kiki-loki"
        with patch.dict(self.mod, readiness=lambda n: n==name):
            req=dict(at=1,unit="libpod-conmon-abc.scope")
            self.assertNotIn("응답 확인",self.check(req,{"abcd":name}))
            self.assertIn("응답 확인",self.check(req,{"abc":name}))
            self.assertIn("검증 실패",self.check(req,{"abc":"kiki-alloy"}))

    def test_child_guard(self):
        child="terminal-lab-deployment-cleanup.service"
        with patch.dict(self.mod["os"].environ,SUDO_UID="1002"), patch.dict(self.mod,
                user_states=lambda:{child:dict(ActiveState="failed",ExecMainStatus="2")},
                read=lambda *args:"Required service is not running and healthy: terminal-lab-proxy"):
            self.assertIn("미충족",self.mod["user_check"]("user@1002.service",child))
            self.assertIn("불일치",self.mod["user_check"]("user@5.service",child))

    def test_rsyslog_matching_and_mismatch(self):
        import os
        import tempfile
        msg = "delivery verification test"
        raw = json.dumps(dict(MESSAGE=msg, SYSLOG_IDENTIFIER="app"))
        if not hasattr(os,"O_NOFOLLOW"):
            self.skipTest("Linux 전용 파일 처리")
        with tempfile.TemporaryFile() as fp:
            fp.write(("app[24]: "+msg+"\n").encode())
            fp.flush()
            with patch.object(os,"open",side_effect=lambda *args:os.dup(fp.fileno())), patch.dict(self.mod,read=lambda *args:raw):
                self.assertIn("내용 일치",self.mod["delivery"]())
                raw=raw.replace("app","other")
                self.assertIn("근거 부족",self.mod["delivery"]())

    def test_selinux(self):
        with patch.dict(self.mod,read=lambda *args:"Enforcing"):
            if Path("/proc/self/mountinfo").exists():
                self.assertIn("Enforcing",self.check(dict(at=1,mount=True),{}))

if __name__=="__main__":
    unittest.main()
