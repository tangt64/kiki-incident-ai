#!/usr/bin/python3
"""One writer, graceful nginx handover, bounded local socket queue. Linux only."""
import argparse
import contextlib
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

PROXY = "/usr/lib/systemd/systemd-socket-proxyd"
APP = "kiki-incident-ai"
UNIT = APP + "-container"
CONF = Path("/etc/nginx/conf.d/kiki-incident-ai.conf")
SERVICE = Path("/etc/systemd/system") / (UNIT + ".service")
UPSTREAM = b"proxy_pass http://127.0.0.1:8088;"


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def run(*args, timeout=20):
    r = subprocess.run(args, capture_output=True, timeout=timeout, text=True)
    require(r.returncode == 0, "command failed: " + " ".join(args[:2]))
    return r.stdout.strip()


def wait(check, seconds, reason):
    end = time.monotonic() + seconds
    while not check():
        require(time.monotonic() < end, reason)
        time.sleep(0.1)


def replace(path, expected, data):
    require(path.is_file() and not path.is_symlink() and path.read_bytes() == expected,
            "concurrent change: " + str(path))
    st = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".kiki-", delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchown(f.fileno(), st.st_uid, st.st_gid)
            shutil.copystat(path, tmp)
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def workers(pid):
    children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    ids = set()
    for child in children:
        try:
            cmd = Path("/proc", child, "cmdline").read_bytes()
            if b"nginx: worker process" in cmd:
                ids.add(child)
        except FileNotFoundError:
            pass
    return ids


def snapshot_web(root, names):
    # Fetch only anonymous public assets. Never copy the container's data,
    # editor backups, credentials or API responses into the nginx tree.
    paths = []
    for name in sorted(set(names)):
        if not re.fullmatch(r"(?:(?:brand|vendor)/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:js|css|svg|png|html)", name):
            continue
        path = "/" if name == "index.html" else "/" + name
        conn = http.client.HTTPConnection("127.0.0.1", 8088, timeout=4)
        try:
            conn.request("GET", path)
            res = conn.getresponse()
            require(res.status == 200 and not res.getheader("Set-Cookie"), "asset unavailable: "+path)
            data = res.read(16*1024*1024+1)
            require(0 < len(data) <= 16*1024*1024, "invalid asset size")
        finally:
            conn.close()
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o644)
        paths.append(path)
    require("/" in paths and "/agents.js" in paths, "missing web entry points")
    for folder in [root, *root.rglob("*")]:
        if folder.is_dir():
            folder.chmod(0o755)
    return paths


def static_routes(root, paths):
    require(re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(root)), "invalid static root")
    headers = """add_header Cache-Control "no-store" always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy no-referrer always;
        add_header X-Kiki-Web handover always;
        types { text/html html; application/javascript js; text/css css; image/svg+xml svg; image/png png; }
        """
    return "".join(f"location = {p} {{ {headers}root {root}; try_files {('/index.html' if p=='/' else p)} =404; }}\n"
                   for p in paths).encode()


VIEWS = ("/api/agent/status", "/api/agent/messages", "/api/watch/nodes")
HELPER = "/usr/local/libexec/kiki-handover-server"


@contextlib.contextmanager
def read_bridge(front, token, data, uid, gid, binary=HELPER):
    # Only these GET handlers return identical data to all monitoring roles.
    # Sessions are never cached. Do not forward token material in argv or env.
    at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    views = {p: request(p, token, timeout=30) for p in VIEWS}
    with subprocess.Popen([binary, "--handover-readonly"], cwd=data, user=uid,
                          group=gid, extra_groups=[], env={}, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as child:
        try:
            child.stdin.write(json.dumps(dict(Token=token, At=at, Views=views)).encode())
            child.stdin.close()
            require(select.select([child.stdout], [], [], 8)[0], "bridge startup timeout")
            port = int(child.stdout.readline())
            require(request("/api/session", token, port=port)["role"] == "admin", "session probe")
            for path in VIEWS:
                require(request(path, token, port=port) == views[path], "snapshot mismatch")
            front.read_port = port
            yield
        finally:
            front.read_port = None
            child.terminate()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()


class Front:
    read_port = None
    routes = b""
    port = 80
    def __init__(self, conf, master, nginx):
        self.conf, self.master, self.nginx = conf, master, nginx

    def reload(self, drain):
        old = workers(self.master)
        require(old, "no nginx worker")
        run(*self.nginx, "-t")
        os.kill(self.master, signal.SIGHUP)
        wait(lambda: workers(self.master) - old, 4, "nginx reload failed")
        if drain:
            wait(lambda: not workers(self.master).intersection(old), 5,
                 "active nginx requests, old service kept online")


def relay(listener, release, uid, gid):
    # No app data, API token or SSH credential passes to this process.
    os.setsid()
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0,1,2):
        os.dup2(null, fd)
    os.close(null)
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    os.read(release, 1)
    os.dup2(listener.fileno(), 3, inheritable=True)
    os.set_inheritable(3, True)
    os.closerange(4, 65536)
    os.execve(PROXY, [PROXY, "--exit-idle-time=20s", "--connections-max=2048",
                      "127.0.0.1:8088"], {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"})


@contextlib.contextmanager
def queue(front, uid=65534, gid=65534):
    """New upstream connections wait in the kernel, never replay a write."""
    require(os.access(PROXY, os.X_OK), "systemd-socket-proxyd missing")
    original = front.conf.read_bytes()
    hosts = re.findall(rb"(?m)^\s*server_name\s+([a-zA-Z0-9.-]+)\s*;", original)
    require(len(hosts) == 1, "expected a single explicit server_name")
    host = hosts[0].decode("ascii")
    require(original.count(UPSTREAM) == 1 and b"proxy_read_timeout 660s;" in original,
            "unexpected proxy configuration")
    run(*front.nginx, "-t")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(2048)
        port = sock.getsockname()[1]
        # Never cache authenticated data. Only short-lived indicator polls
        # get a public, data-free pending response during the handover.
        pending = b"""set $kiki_poll "$request_method:$uri";
        if ($kiki_poll = "GET:/api/agents/discussion-status") {
            add_header Cache-Control "no-store" always;
            add_header Retry-After 2 always;
            return 202 '{"status":"updating"}';
        }
        """
        if front.read_port:
            for path in ("/health", "/api/session", "/api/auth/status", *VIEWS):
                pending += (f'if ($kiki_poll = "GET:{path}") {{ proxy_pass http://127.0.0.1:{front.read_port}; }}\n').encode()
        temporary = original.replace(UPSTREAM, pending + UPSTREAM.replace(b"8088", str(port).encode()))
        require(front.routes and temporary.count(b"location / {") == 1, "missing static routes")
        temporary = temporary.replace(b"location / {", front.routes + b"location / {")
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(write_fd)
                relay(sock, read_fd, uid, gid)
            finally:
                os._exit(127)
        os.close(read_fd)
        changed = False
        try:
            replace(front.conf, original, temporary)
            changed = True
            try:
                front.reload(drain=True)
            finally:
                # The temporary route only exists in the running worker generation.
                replace(front.conf, temporary, original)
            require(os.waitpid(pid, os.WNOHANG)[0] == 0, "queue process exited")
            for path in ("/", "/agents.js"):
                c = http.client.HTTPConnection("127.0.0.1", front.port, timeout=2)
                try:
                    c.request("GET", path, headers={"Host": host})
                    res = c.getresponse()
                    file = front.root / (path.lstrip("/") or "index.html")
                    require(res.status == 200 and res.getheader("X-Kiki-Web") == "handover"
                            and res.read() == file.read_bytes(),
                            "static delivery failed")
                finally:
                    c.close()
            if front.read_port:
                c = http.client.HTTPConnection("127.0.0.1", front.port, timeout=2)
                try:
                    c.request("GET", "/health", headers={"Host":host})
                    res = c.getresponse()
                    require(res.status == 202 and json.loads(res.read())["ready"] is False, "bridge routing")
                finally:
                    c.close()
            yield
        finally:
            # Wake the listener, then let the relay outlive the deployment command
            # until nginx finishes serving the queued generation.
            os.close(write_fd)
            if changed:
                # Keep the relay alive while the temporary worker drains.
                try:
                    prev = workers(front.master)
                    front.reload(drain=False)
                    if front.read_port:
                        end = time.monotonic()+4
                        while prev & workers(front.master) and time.monotonic()<end:
                            time.sleep(.1)
                finally:
                    require(front.conf.read_bytes() == original, "verify nginx config")


def request(path, token="", timeout=3, port=8088):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"X-Incident-Token": token} if token else {})
        response = conn.getresponse()
        require(response.status == 200, "not ready: " + path.split("?")[0])
        return json.loads(response.read())
    finally:
        conn.close()


def ready(token):
    try:
        return (request("/health")["status"] == "ok" and
                request("/api/session", token)["role"] == "admin" and
                not request("/api/settings/handoff", token)["enabled"])
    except (OSError, http.client.HTTPException, ValueError, KeyError, RuntimeError):
        return False


def transition(front, guard, switch, check, restore, recovered, timeout=35):
    """Preflight is outside the queue. Never start two instances on one data volume."""
    guard()
    with queue(front):
        guard()
        try:
            switch()
            wait(check, timeout, "candidate readiness failed")
        except BaseException:
            print("Restoring previous release", flush=True)
            restore()
            wait(recovered, 40, "old release failed readiness, operator required")
            raise


def inspect(name):
    return json.loads(run("podman", "inspect", name))[0]


def probe_relay():
    # Fail before reloading nginx if local socket activation or the relay is broken.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(4)
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(write_fd)
                relay(sock, read_fd, 65534, 65534)
            finally:
                os._exit(127)
        os.close(read_fd)
        os.close(write_fd)
        try:
            require(request("/health", port=sock.getsockname()[1])["status"] == "ok",
                    "local relay check failed")
        finally:
            if not os.waitpid(pid, os.WNOHANG)[0]:
                os.kill(pid, signal.SIGTERM)
                os.waitpid(pid, 0)


def deploy(expected, image, check_only=False):
    require(os.geteuid() == 0, "run as root")
    for tag in (expected, image):
        require(re.fullmatch(r"localhost/kiki-incident-ai:[A-Za-z0-9_.-]{1,120}", tag),
                "invalid image tag")
    require(check_only or expected != image, "same image tag")
    require(run("systemctl", "show", UNIT, "-p", "FragmentPath", "--value") == str(SERVICE),
            "unexpected systemd unit")
    before = inspect(APP)
    old = SERVICE.read_bytes()
    require(before["ImageName"] == expected and old.count(expected.encode()) == 1 and
            b"--name kiki-incident-ai " in old and b"--network host " in old,
            "release or unit mismatch")
    def image_id(name):
        return run("podman", "image", "inspect", "--format", "{{.Id}}", name)
    require(image_id(expected) == before["Image"], "previous image was retagged")
    target = image_id(image)
    env = dict(v.split("=", 1) for v in before["Config"]["Env"] if "=" in v)
    token = env["INCIDENT_API_TOKEN"]
    require(not env.get("INCIDENT_HANDOFF_CONFIG_FILE") and ready(token),
            "check readiness and ensure delivery is disabled")
    candidate = old.replace(expected.encode(), image.encode(), 1)
    config = Path("/etc/kiki-incident-ai/container.env")
    original_env = config.read_bytes()
    front = Front(CONF, int(run("systemctl", "show", "nginx", "-p", "MainPID", "--value")),
                  ["/usr/sbin/nginx"])
    require(CONF.read_bytes().count(UPSTREAM) == 1 and workers(front.master), "nginx upstream mismatch")
    run(*front.nginx, "-t")
    probe_relay()
    if check_only:
        print("Preflight OK: nginx, local relay, app, admin session, delivery disabled")
        return

    def get(path):
        return request(path, token, timeout=30)
    # No synthetic incidents or messages. Use the saved, disabled policy as-is.
    def guard():
        require(SERVICE.read_bytes() == old and config.read_bytes() == original_env and
                inspect(APP)["Id"] == before["Id"] and image_id(image) == target and
                image_id(expected) == before["Image"] and ready(token), "deployment drift")
        processes = run("podman", "top", APP, "state,comm").splitlines()[1:]
        live = [r.split()[1] for r in processes if r.split() != ["Z", "ssh"]]
        require(live == ["incident-server"], "SSH or container task in progress")
    def idle():
        if get("/api/demo/chaos")["running"] or get("/api/autopilot/status").get("active_tasks"):
            return False
        if any(j.get("status") in ("checking","running","executing","applying","preparing","cancelling")
               for j in get("/api/museum").get("jobs") or []):
            return False
        agents = get("/api/agents")
        if any(j.get("state") in ("running", "queued") for j in agents.get("executions") or []):
            return False
        if any(j.get("state") == "running" and j.get("mode") not in ("evidence","inspect","check","analysis")
               for j in agents.get("activities") or []):
            return False
        status = get("/api/agent/status")
        return not (status["running"] or status["analysis_queue"]["queued"] or status["analysis_queue"]["running"])
    require(idle(), "automation active, try later")
    # One last check after the old nginx generation drains, including manual jobs
    # that were started by an in-flight request during the first inspection.
    def final_guard():
        require(not request("/api/autopilot/status", token, timeout=6).get("active_tasks"),
                "recovery started during drain")
        guard()
    def restart(current, update):
        replace(SERVICE, current, update)
        run("systemctl", "daemon-reload")
        run("systemctl", "restart", UNIT, timeout=55)
    def rollback():
        if SERVICE.read_bytes() == old:
            return
        restart(candidate, old)
    def same_runtime(cid):
        if not ready(token):
            return False
        now = inspect(APP)
        def mounts(obj):
            return sorted((d["Source"],d["Destination"],d["RW"]) for d in obj["Mounts"])
        require(now["Image"] == cid and mounts(now) == mounts(before) and
                sorted(now["Config"]["Env"]) == sorted(before["Config"]["Env"]),
                "wrong image or runtime changed")
        return True
    with tempfile.TemporaryDirectory(prefix="kiki-web-", dir="/usr/share/nginx") as folder:
        front.root = Path(folder)
        names = run("podman", "exec", APP, "find", "/app/web", "-type", "f").splitlines()
        paths = snapshot_web(front.root, [n.removeprefix("/app/web/") for n in names])
        if Path("/sys/fs/selinux/enforce").exists():
            run("chcon", "-R", "--reference=/usr/share/nginx/html", folder)
        front.routes = static_routes(front.root, paths)
        require(env.get("INCIDENT_DATA")=="/data/incidents.json" and
                env.get("INCIDENT_TOKENS_FILE")=="/data/tokens.json" and
                not env.get("INCIDENT_USERS_FILE") and before["Config"]["User"]=="10001:10001",
                "unexpected authentication paths")
        data = next(d["Source"] for d in before["Mounts"] if d["Destination"]=="/data")
        with read_bridge(front,token,data,10001,10001):
            transition(front, final_guard, lambda: restart(old, candidate), lambda: same_runtime(target),
                       rollback, lambda: same_runtime(before["Image"]))
    print("Ready. Previous tag:", expected, "Current tag:", image)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-image", required=True)
    parser.add_argument("--to-image")
    parser.add_argument("--check", action="store_true", help="Readiness checks only. No reload or restart.")
    opts = parser.parse_args()
    if not opts.to_image and not opts.check:
        parser.error("--to-image is required for a switch")
    os.umask(0o077)
    with open("/run/kiki-incident-rollout.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deploy(opts.from_image, opts.to_image or opts.from_image, opts.check)
