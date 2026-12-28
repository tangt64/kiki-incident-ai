"""운영 데이터나 명령 인자를 받지 않는 읽기 전용 검사."""
import http.client
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse

def get(port, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", path)
        r = conn.getresponse()
        b = r.read(8388609)
        if r.status != 200 or len(b) > 8388608:
            raise ValueError()
        return b.decode()
    finally:
        conn.close()

def command(*args):
    return subprocess.check_output(args, timeout=3, stderr=subprocess.DEVNULL).decode()

def mount_proof(boot):
    # 기존에 경고와 연결된 Podman 작업과 같은 이미지의 주기적 성공을 요구한다.
    unit = "terminal-lab-osc.service"
    if command("getenforce").strip() != "Enforcing" or command("systemctl","--user","is-active",unit).strip() != "active":
        return {}
    journal = ["sudo","-n","journalctl","--no-pager","-q","-b","-o","json"]
    warnings = command(*journal,"-k","-n","36","--grep=SELinux: mount invalid.*cgroup2","--output-fields=MESSAGE")
    history = command(*journal,"-n","480","_SYSTEMD_USER_UNIT="+unit,"_COMM=podman","_UID="+str(os.getuid()),
                      "--output-fields=PODMAN_EVENT,PODMAN_ID,PODMAN_EXIT_CODE,PODMAN_IMAGE")
    return check_mount_rows(boot, warnings, history, int(time.time()))

def check_mount_rows(boot, warnings, history, now):
    def parse(text):
        for line in text.splitlines():
            row = json.loads(line)
            t = int(row["__REALTIME_TIMESTAMP"])
            if row["_BOOT_ID"] != boot.replace("-", "") or t <= 0 or t > (now+1)*1000000:
                raise ValueError()
            yield t,row
    stamps = [t for t,row in parse(warnings) if row["MESSAGE"].rstrip().endswith("(dev cgroup2, type cgroup2)")]
    if not stamps or max(stamps) > (now-240)*1000000:
        return {}
    by_id = {}
    for t,row in parse(history):
        image = row.get("PODMAN_IMAGE","")
        cid = row.get("PODMAN_ID","")
        if not re.fullmatch("sha256:[0-9a-f]{64}",image) or not re.fullmatch("[0-9a-f]{64}",cid):
            continue
        ev = row["PODMAN_EVENT"]
        if ev in ("create","init","start","died"):
            group = by_id.setdefault((image[7:],cid),{})
            if ev in group:
                return {}
            group[ev] = t
            if ev == "died":
                group["rc"] = row.get("PODMAN_EXIT_CODE")
    sources = set()
    success = []
    for (img,_),ev in by_id.items():
        if "create" not in ev or "init" not in ev:
            continue
        if any(0 < stamp-ev["create"] <= 500000 and 0 < ev["init"]-stamp <= 500000 for stamp in stamps):
            sources.add(img)
        if ev["create"] <= max(stamps):
            continue
        if "died" not in ev:
            # 장기 실행 중인 IPC 중계기는 정기 검사로 세지 않는다.
            continue
        if ev["rc"]!="0" or not ev["create"] <= ev["init"] <= ev.get("start",0) <= ev["died"]:
            return {}
        success.append((ev["died"]//1000000,img))
    if len(sources)!=1 or len(success)<2:
        return {}
    img = sources.pop()
    if any(name!=img for _,name in success):
        return {}
    times = sorted(t for t,_ in success)
    if now-times[-1]>175 or times[-1]-times[0]<110:
        return {}
    return {"mountImage":img, "mountSince":times[0], "mountLatest":times[-1]}

def probe(check_loki=True):
    out = {"uid": os.getuid(), "boot": open("/proc/sys/kernel/random/boot_id").read().strip()}
    for arg in sys.argv:
        if arg.startswith("host="):
            out["history"] = host_checks(arg[5:],out["boot"])
    if "check-mount" in sys.argv:
        try:
            out.update(mount_proof(out["boot"]))
        except (OSError, KeyError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
            pass
    try:
        units = command("systemctl", "--user", "list-units", "--plain", "--no-legend", "--no-pager")
        out["bus"] = "dbus.socket" in units and "active" in command("systemctl", "--user", "is-active", "dbus.socket").split()
        recent = command("journalctl", "--user", "-q", "--since=-15min", "--no-pager", "-n", "1", "-o", "json")
        if json.loads(recent).get("__CURSOR"):
            out["quiet"] = not command("journalctl","--user","-q","--since=-15min","-n","1","-o","cat","_COMM=dbus-broker","--grep=Peer .*being disconnected").strip()
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    if not check_loki:
        return out
    try:
        out["scopes"] = re.findall(r"libpod-([a-f0-9]{64})[.]scope +loaded +active +running", command("systemctl","list-units","--no-legend","--plain","--no-pager","libpod-*.scope"))
        if get(3100,"/ready").strip() != "ready" or "ready" not in get(12345,"/-/ready").lower():
            return out
        metrics = get(12345,"/metrics")
        def metric(name):
            values = re.findall("^"+name+r"(?:[{].*[}])? ([0-9.eE+-]+)$", metrics, re.M)
            if not values:
                raise ValueError()
            return int(sum(map(float, values)))
        if metric("loki_write_dropped_entries_total") != 0 or metric("loki_source_journal_target_lines_total") < 1:
            return out
        out["sent"] = metric("loki_write_sent_entries_total")
        path = latest_journal_path()
        res = json.loads(get(3100,path))
        if res["status"] != "success":
            return out
        out["latest"] = max(int(t) for row in res["data"]["result"] for t, _ in row["values"])
        out["fresh"] = 0 <= time.time()-out["latest"]/1e9 < 120
        rings = [get(3100, p) for p in ("/ring","/scheduler/ring","/compactor/ring")]
        out["rings"] = all(">ACTIVE<" in r and ">UNHEALTHY<" not in r for r in rings)
    except (ValueError, OSError, IndexError, KeyError, TypeError, http.client.HTTPException, subprocess.SubprocessError):
        pass
    return out

if __name__ == "__main__":
    print(json.dumps(probe("skip-loki" not in sys.argv)))
