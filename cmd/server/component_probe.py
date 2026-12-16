"""관리 대상 Linux 노드에서 실행하는 읽기 전용 점검."""
import concurrent.futures
import json
import os
import shutil
import subprocess

os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

def run(*args):
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=4)
        return result.returncode, result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None, b""

def endpoint(port, path):
    if not shutil.which("curl"):
        return "unknown"
    code, status = run("curl", "-q", "--noproxy", "*", "-s", "-o", "/dev/null",
                       "--max-time", "3", "-w", "%{http_code}",
                       "http://127.0.0.1:%s%s" % (port, path))
    if code is None:
        return "unknown"
    return "ready" if code == 0 and status.startswith(b"2") else "failed"

def container(name, port, path):
    code, value = run("podman", "container", "inspect", "--format", "{{.State.Status}}", "kiki-"+name)
    state = "unknown"
    if code == 0:
        if value == b"running":
            state = "running"
        elif value in (b"exited", b"stopped", b"created", b"paused", b"configured"):
            state = "stopped"
    elif run("podman", "container", "exists", "kiki-"+name)[0] == 1:
        state = "missing"
    return [state, endpoint(port, path)]

def unit(name):
    code, value = run("systemctl", "show", "-p", "LoadState", "-p", "ActiveState", name)
    props = value.splitlines()
    if code != 0:
        return "unknown"
    if b"LoadState=not-found" in props:
        return "missing"
    if b"ActiveState=active" in props:
        return "running"
    if b"ActiveState=failed" in props:
        return "failed"
    return "stopped" if b"ActiveState=inactive" in props else "unknown"

def tool(name):
    path = shutil.which(name)
    if not path:
        return ["missing"]
    code, _ = run(path, "--version")
    return ["available" if code == 0 else "unknown" if code is None else "failed"]

def collect():
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        tasks = {name: pool.submit(container, name, port, path) for name, port, path in (
            ("node-exporter", 9100, "/metrics"), ("prometheus", 9090, "/-/ready"),
            ("loki", 3100, "/ready"), ("alloy", 12345, "/-/ready"))}
        for name in ("trivy", "oscap"):
            tasks[name] = pool.submit(tool, name)
        report = {"gatewayd": [unit("systemd-journal-gatewayd.socket"), endpoint(19531, "/")],
                  "journald": [unit("systemd-journald.service")], "auditd": [unit("auditd.service")]}
        report.update({name: task.result() for name, task in tasks.items()})
        return report

if __name__ == "__main__":
    print(json.dumps(collect()))
