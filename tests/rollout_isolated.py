"""Linux namespace test. Only run on isolated loopback. No production settings."""
import argparse
import http.client
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import kiki_rollout as deploy


def exercise(binary, root, delay):
    uid = pwd.getpwnam("nobody").pw_uid
    gid = pwd.getpwnam("nobody").pw_gid
    token = secrets.token_hex(32)
    base = root / "data"
    base.mkdir(mode=0o700)
    os.chown(base, uid, gid)
    shutil.copyfile(binary, root / "incident-server")
    os.chmod(root / "incident-server", 0o755)
    conf = root / "app.conf"
    conf.write_text("""server {
    listen 127.0.0.1:18087;
    server_name localhost;
    location / {
        proxy_pass http://127.0.0.1:8088;
        proxy_read_timeout 660s;
    }
}""")
    src = conf.read_bytes()
    (root / "nginx.conf").write_text(f"""
worker_processes 2;
pid {root}/nginx.pid;
error_log {root}/error.log warn;
events {{worker_connections 1024;}}
http {{
    access_log {root}/access.log combined;
    client_body_temp_path {root}/body;
    proxy_temp_path {root}/proxy;
    include {conf};
}}""")
    app = None
    clients = []
    nginx = ["/usr/sbin/nginx", "-p", str(root), "-c", str(root / "nginx.conf")]
    front = None

    def start():
        nonlocal app
        assert app is None or app.poll() is not None
        app = subprocess.Popen(["/usr/bin/setpriv", "--no-new-privs", "--reuid", str(uid),
            "--regid", str(gid), "--clear-groups", "./incident-server"], cwd=root,
            env={"PATH":"/usr/bin:/bin", "INCIDENT_API_TOKEN":token, "INCIDENT_ADDR":"127.0.0.1:8088",
                 "INCIDENT_REGISTER_LOCAL_NODE":"false","INCIDENT_DATA":str(base / "data.json")},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop():
        if app is not None and app.poll() is None:
            app.terminate()
            app.wait(timeout=10)

    def ready():
        return deploy.ready(token)

    def guard():
        assert ready() and app.poll() is None

    def begin_clients(case):
        # Separate processes so the rollout runner itself is single-threaded at fork.
        (root / "marker").write_text(case)
        for index in range(5):
            pid = os.fork()
            if pid == 0:
                try:
                    with (root / (case + str(index))).open("w") as out:
                        while (root / "marker").exists():
                            t = time.monotonic()
                            code = 0
                            path = ["/health", "/api/session", "/api/settings/handoff/test",
                                    "/api/agent/status", "/api/settings/handoff"][index]
                            conn = http.client.HTTPConnection("127.0.0.1", 18087, timeout=55)
                            try:
                                preview = index == 2
                                conn.request("POST" if preview else "GET", path,
                                    '{"action":"preview","channel":"email"}' if preview else None,
                                    headers={"X-Incident-Token":token,"Content-Type":"application/json"})
                                res = conn.getresponse()
                                data = json.loads(res.read()) if res.status == 200 else {}
                                assert not preview or (data.get("sent") == 0 and data.get("action") == "preview")
                                if res.status==202:
                                    assert path=="/health" and json.loads(res.read())["ready"] is False
                                if index in (0,1,3):
                                    assert time.monotonic()-t < 2
                                code = res.status
                            except Exception:
                                pass
                            finally:
                                conn.close()
                            print(code, round(time.monotonic()-t, 3), file=out, flush=True)
                            time.sleep(0.12)
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            clients.append(pid)
        time.sleep(.6)

    def finish_clients(case):
        time.sleep(.7)
        (root / "marker").unlink()
        for pid in clients:
            assert os.waitpid(pid, 0)[1] == 0
        clients.clear()
        values = [line.split() for i in range(5) for line in (root / (case+str(i))).read_text().splitlines()]
        status = [code for code, _ in values]
        print(case, "requests", len(status), "updating", status.count("202"),
              "max_seconds", max(float(t) for _,t in values), flush=True)
        assert len(status)>20 and set(status)<={"200","202"} and conf.read_bytes()==src
        assert ready()

    try:
        web = root / "web"
        web.mkdir()
        (web / "index.html").write_text("<html>office</html>")
        (web / "agents.js").write_text("let agents=[];")
        (web / "site.css").write_text("body{}")
        start()
        deploy.wait(ready, 15, "cannot start isolated app")
        deploy.probe_relay()
        deploy.run(*nginx)
        front = deploy.Front(conf, int((root/"nginx.pid").read_text()), nginx)
        front.port = 18087
        front.root = root / "public"
        paths = deploy.snapshot_web(front.root, ["index.html","site.css","agents.js","api/x.js","../secret.js","index.html.bak"])
        assert set(paths)=={"/","/site.css","/agents.js"}
        front.routes = deploy.static_routes(front.root, paths)
        deploy.wait(lambda: deploy.workers(front.master), 2, "no workers")
        stop()
        conn = http.client.HTTPConnection("127.0.0.1", 18087, timeout=3)
        conn.request("GET", "/health")
        assert conn.getresponse().status == 502
        conn.close()
        print("baseline: reproduced 502 with no upstream",flush=True)
        start()
        deploy.wait(ready, 15, "restart failed")
        def switch():
            stop()
            for path in ("/api/session","/api/auth/status",*deploy.VIEWS):
                c=http.client.HTTPConnection("127.0.0.1",18087,timeout=1)
                c.request("GET",path,headers={"X-Incident-Token":token})
                res=c.getresponse()
                assert res.status==200 and res.getheader("X-Kiki-API")=="handover"
                json.loads(res.read())
                c.close()
            for bad in ("","invalid"):
                c=http.client.HTTPConnection("127.0.0.1",18087,timeout=1)
                c.request("GET","/api/watch/nodes",headers={"X-Incident-Token":bad})
                assert c.getresponse().status==401
                c.close()
            for path, mime, expected in [("/", "text/html", b"<html>office</html>"),
                                         ("/agents.js","application/javascript",b"let agents=[];"),
                                         ("/site.css","text/css",b"body{}")]:
                c=http.client.HTTPConnection("127.0.0.1",18087,timeout=1)
                c.request("GET",path+"?version=2")
                r=c.getresponse()
                assert r.status==200 and r.getheader("Content-Type").startswith(mime) and r.read()==expected
                c.close()
            c=http.client.HTTPConnection("127.0.0.1",18087,timeout=1)
            try:
                c.request("GET","/api/agents/discussion-status")
                r=c.getresponse()
                assert r.status==202 and r.getheader("Cache-Control")=="no-store"
                assert json.loads(r.read())=={"status":"updating"}
            finally:
                c.close()
            time.sleep(delay)
            start()
        # Leave a preview POST open on the old worker. Handover must wait for it,
        # then run the candidate without ever forwarding that request twice.
        held = http.client.HTTPConnection("127.0.0.1", 18087, timeout=12)
        body = b'{"action":"preview","channel":"email"}'
        held.putrequest("POST","/api/settings/handoff/test")
        held.putheader("Content-Length",str(len(body)))
        held.putheader("Content-Type","application/json")
        held.putheader("X-Incident-Token",token)
        held.endheaders()
        held.send(body[:-1])
        pid = os.fork()
        if pid == 0:
            try:
                time.sleep(1.8)
                held.send(body[-1:])
                res=held.getresponse()
                valid=res.status==200 and json.loads(res.read())["sent"]==0
                held.close()
                os._exit(0 if valid else 1)
            except BaseException:
                os._exit(1)
        held.close()
        clients.append(pid)
        begin_clients("switch")
        with deploy.read_bridge(front,token,base,uid,gid,str(root/"incident-server")):
            deploy.transition(front, guard, switch, ready, start, ready)
        finish_clients("switch")
        begin_clients("rollback")
        try:
            with deploy.read_bridge(front,token,base,uid,gid,str(root/"incident-server")):
                deploy.transition(front, guard, stop, lambda:False, start, ready, timeout=2)
            raise AssertionError("failed candidate not rejected")
        except RuntimeError as err:
            assert "candidate readiness failed" in str(err)
        finish_clients("rollback")
        count = [0]
        def busy():
            guard()
            count[0]+=1
            if count[0]==2:
                raise RuntimeError("simulated active work")
        original = app.pid
        begin_clients("abort")
        try:
            deploy.transition(front, busy, stop, ready, start, ready)
            raise AssertionError("active task not protected")
        except RuntimeError as err:
            assert "active work" in str(err)
        assert app.pid==original
        finish_clients("abort")
        logs = (root/"access.log").read_text().splitlines()
        assert sum(" 502 " in row for row in logs)==1
        posted = sum('POST /api/settings/handoff/test ' in row for row in logs)
        expected = sum(len((root/(case+"2")).read_text().splitlines()) for case in ["switch","rollback","abort"])
        assert expected+1==posted
        print("PASS preview requests",posted,"no duplicates; sent 0; nginx restored",flush=True)
    finally:
        (root/"marker").unlink(missing_ok=True)
        for pid in clients:
            os.kill(pid,signal.SIGTERM)
            os.waitpid(pid,0)
        if front:
            os.kill(front.master,signal.SIGQUIT)
        stop()


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("binary",type=Path)
    ap.add_argument("--delay",type=float,default=15)
    opts=ap.parse_args()
    if os.geteuid()!=0 or os.stat("/proc/self/ns/net").st_ino==os.stat("/proc/1/ns/net").st_ino:
        sys.exit("require isolated Linux network namespace")
    if os.listdir("/sys/class/net")==[]:
        sys.exit("loopback required")
    assert deploy.run("ip","-o","link","show").count("\n")==0 and " lo:" in deploy.run("ip","-o","link","show")
    with tempfile.TemporaryDirectory(prefix="kiki-deploy-check-") as folder:
        os.chmod(folder,0o755)
        exercise(opts.binary,Path(folder),opts.delay)
