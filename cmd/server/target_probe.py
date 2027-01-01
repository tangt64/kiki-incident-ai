"""읽기 전용. 원문, 사용자, 명령 인자와 환경 변수는 반환하지 않는다."""
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time

PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
UNIT = re.compile(r"[a-zA-Z0-9_@.:-]{1,180}\.service")
COMM = re.compile(r"[a-zA-Z0-9_.+-]{1,32}")
CID = re.compile(r"[0-9a-f]{64}")
end = time.monotonic() + 18


def read(*args):
    remaining = end - time.monotonic()
    if remaining <= 0:
        return None
    try:
        return subprocess.check_output(args, timeout=min(3, remaining), stderr=subprocess.DEVNULL,
                                       env={"PATH": PATH, "LC_ALL": "C", "HOME": "/root", "TZ":"UTC"},
                                       stdin=subprocess.DEVNULL).decode("utf8", "replace")
    except (OSError, subprocess.SubprocessError):
        return None


"""관찰 전용 기능 확인. 대상 이름을 실행 명령으로 변환하지 않는다."""
import datetime
import functools
import http.client
import os
import stat

ENDPOINTS = {"kiki-node-exporter": (9100, "/metrics", b"node_exporter_build_info"),
             "kiki-prometheus": (9090, "/-/ready", b"Ready"),
             "kiki-loki": (3100, "/ready", b"ready"),
             "kiki-alloy": (12345, "/-/ready", b"ready")}


@functools.lru_cache(maxsize=4)
def readiness(name):
    port, path, marker = ENDPOINTS[name]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status == 200 and marker.lower() in response.read(2097152).lower()
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def rows(raw):
    for line in (raw or "").splitlines():
        try:
            item = json.loads(line)
            if isinstance(item, dict):
                yield item
        except ValueError:
            continue


def delivery(minimum=16):
    options = ("--all", "-t", "kiki-delivery-check", "-n", "4") if minimum > 512 else ("-n", "300")
    raw = read("journalctl", "--since=-5min", *options, "-q", "-o", "json",
               "--output-fields=MESSAGE,SYSLOG_IDENTIFIER")
    if minimum > 512 and not raw:
        raw = read("journalctl", "--since=-5min", "--all", "-n", "16", "-q", "-o", "json",
                   "--output-fields=MESSAGE,SYSLOG_IDENTIFIER")
    size = 8388608 if minimum > 512 else 262144
    try:
        fd = os.open("/var/log/messages", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0 <= time.time()-info.st_mtime <= 300:
                return "messages 파일 최신 기록 없음"
            stream.seek(max(0, info.st_size-size))
            lines = stream.read(size).decode("utf8", "replace").splitlines()
    except OSError:
        return "messages 파일 확인 불가"
    for row in rows(raw):
        msg, app = row.get("MESSAGE"), row.get("SYSLOG_IDENTIFIER")
        if not isinstance(msg, str) or not minimum <= len(msg) <= max(512, minimum*4) or not isinstance(app, str) or not app:
            continue
        if minimum > 512 and app == "kiki-delivery-check" and (not re.fullmatch(r"kiki-verify-([a-f0-9]{32}) [a-f0-9]+ END-kiki-verify-\1", msg)):
            continue
        if any(line.endswith(msg) and app in line[:-len(msg)] for line in lines):
            return "최근 5분 journal과 로컬 messages 내용 일치 · 외부 수신 미확인"
    return "최근 journal과 messages 일치 근거 부족"


def props(data):
    return dict(line.split("=", 1) for line in (data or "").splitlines() if "=" in line)


def cache_check(stamp):
    data = props(read("systemctl", "show", "dnf-makecache.service", "--property=Result,ActiveState,ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp"))
    timer = (read("systemctl", "is-active", "dnf-makecache.timer") or "").strip()
    try:
        start, finish = [datetime.datetime.strptime(data[key], "%a %Y-%m-%d %H:%M:%S UTC").replace(
            tzinfo=datetime.timezone.utc).timestamp() for key in ("ExecMainStartTimestamp", "ExecMainExitTimestamp")]
    except (KeyError, ValueError):
        return "DNF 실행 시각 확인 불가"
    if not (stamp < start <= finish <= time.time() and data.get("Result") == "success"
            and data.get("ActiveState") == "inactive" and data.get("ExecMainStatus") == "0" and timer == "active"):
        return "DNF 장애 이후 성공 실행 또는 타이머 활성 확인 필요"
    logs = read("journalctl", "-q", "-u", "dnf-makecache.service", "--since=@%d" % start,
                "--until=@%d" % (finish+1), "-n", "60", "-o", "cat") or ""
    warning = " · 저장소 중복 설정 경고" if "listed more than once" in logs else ""
    return "DNF 장애 이후 정상 종료 · 타이머 활성" + warning


@functools.lru_cache(maxsize=1)
def user_states():
    uid = os.getenv("SUDO_UID", "")
    if not re.fullmatch("[1-9][0-9]{0,8}", uid):
        return {}
    gid = os.getenv("SUDO_GID", "")
    if not re.fullmatch("[0-9]{1,10}", gid):
        return {}
    runtime = "/run/user/" + uid
    data = read("setpriv", "--reuid="+uid, "--regid="+gid, "--clear-groups", "--no-new-privs",
                "env", "-i", "PATH="+PATH, "LC_ALL=C", "TZ=UTC", "XDG_RUNTIME_DIR="+runtime,
                "DBUS_SESSION_BUS_ADDRESS=unix:path="+runtime+"/bus",
                "systemctl", "--user", "show", "--all", "--no-pager",
                "--property=Id,Result,ActiveState,Type,ExecMainStartTimestamp,Transient,ExecMainStatus,ExecMainExitTimestamp,ActiveEnterTimestamp", "*.service")
    return {x["Id"]: x for x in (props(block) for block in (data or "").split("\n\n")) if x.get("Id")}


def user_check(unit, child):
    uid = os.getenv("SUDO_UID", "")
    if unit != "user@"+uid+".service":
        return "사용자 관리자 계정 불일치"
    states = user_states()
    if not states:
        return "사용자 관리자 조회 불가"
    if not child:
        return "사용자 서비스 실패 %d건" % sum(v.get("ActiveState") == "failed" for v in states.values())
    state = states.get(child)
    if not state:
        return "하위 서비스 현재 로드 정보 없음"
    code = state.get("ExecMainStatus", "")
    if state.get("ActiveState") != "failed":
        return "하위 서비스 실패 상태 아님 · 업무 결과 별도 검증 필요"
    reason = "하위 서비스 실패 · 종료 코드 "+(code if code.isdigit() else "미확인")
    if state.get("Transient") == "yes":
        return reason+" · 일시적 작업, 생성한 프로세스 확인 필요"
    if child == "terminal-lab-deployment-cleanup.service":
        logs = read("journalctl", "-q", "_UID="+uid, "_SYSTEMD_USER_UNIT=terminal-lab-deployment-cleanup.service",
                    "-n", "12", "-o", "cat") or ""
        if "Required service is not running and healthy: terminal-lab-proxy" in logs:
            return reason+" · 기존 terminal-lab-proxy 상태 조건 미충족, 활성 프록시와 정리 정책 대조 필요"
    return reason


def user_journal_clear(raw):
    if raw is None:
        return False
    lines=raw.splitlines()
    if len(lines)>=2000:
        return False
    records=list(rows(raw))
    if len(records)!=len(lines):
        return False
    streams={}
    for item in records:
        streams.setdefault((item.get("_PID"),item.get("_COMM"),item.get("CONTAINER_ID_FULL")),[]).append(item)
    records=[row for stream in streams.values() for row in stream]
    patterns=[r"\[perf\] slow-api \{",r"requestId: '[0-9a-f-]{36}',",r"instance: [0-9]+,",
              r"role: '[a-zA-Z0-9_-]+',",r"method: '(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)',",
              r"path: '/[^'\r\n]*',",r"status: 2[0-9]{2},",r"ms: [0-9]+,",
              r"dbPool: \{ initialized: (true|false), max: \d+, total: \d+, idle: \d+, waiting: \d+ \}",r"\}"]
    n=0
    while n<len(records):
        first=records[n]
        msg=first.get("MESSAGE")
        if not isinstance(msg,str) or first.get("PRIORITY")!="3":
            return False
        if first.get("_COMM")=="conmon" and re.fullmatch(r"[0-9:. -]+UTC \[[0-9]+\] LOG: +checkpoint (starting: (time|wal|force)|complete: wrote [0-9]+ buffers? [^\r\n]+)",msg.strip()) and not re.search("(?i)error|fail|panic|fatal|timeout",msg):
            n+=1
            continue
        if first.get("_COMM")=="conmon" and msg.strip().startswith("{"):
            item=json.loads(msg)
            if (isinstance(item,dict) and set(item)=={"action","stage","status","subject","time"} and item["action"]=="monitor"
                and item["stage"]=="" and item["status"]==200 and isinstance(item["subject"],str) and item["subject"] and item["time"]>0):
                n+=1
                continue
        block=records[n:n+len(patterns)]
        if len(block)!=len(patterns) or not first.get("_PID"):
            return False
        for row,pattern in zip(block,patterns):
            if any(row.get(k)!=first.get(k) for k in ("_PID","_COMM","CONTAINER_ID_FULL","PRIORITY")):
                return False
            if not isinstance(row.get("MESSAGE"),str) or not re.fullmatch(pattern,row["MESSAGE"].strip()):
                return False
            if not 0<=int(row["__REALTIME_TIMESTAMP"])-int(first["__REALTIME_TIMESTAMP"])<=1000000:
                return False
        n+=len(block)
    return True

def production_rows(raw, validation):
    if not validation or raw is None:
        return raw
    lines = raw.splitlines()
    if len(lines) >= 2000:
        return None
    keep = []
    for line in lines:
        row = json.loads(line)
        if row.get("_COMM") == "conmon" and row.get("CONTAINER_ID_FULL") in validation["ids"]:
            continue
        if row.get("_COMM") == "pasta" and row.get("_PID") and validation["events"].get(row.get("__REALTIME_TIMESTAMP")) == row["_PID"]:
            continue
        keep.append(line)
    return "\n".join(keep)


def service_proof(unit, running, stamp, validation=None):
    state = props(read("systemctl", "show", "--property=ActiveState,Result", unit) or "")
    if unit.startswith("systemd-coredump@"):
        failed = read("systemctl", "list-units", "--failed", "--no-legend", "systemd-coredump@*.service")
        if failed is None or failed.strip() or state.get("ActiveState") != "inactive":
            return "덤프 실패 유닛 잔존 또는 조회 실패"
        later = read("journalctl", "-q", "-t", "systemd-coredump", "--since=@%d" % (stamp+1),
                     "-n", "20", "-o", "json", "--output-fields=COREDUMP_FILENAME,COREDUMP_SIGNAL")
        for item in rows(later):
            name = item.get("COREDUMP_FILENAME")
            if isinstance(name, str) and re.fullmatch(r"/var/lib/systemd/coredump/core[.][^/]+", name) and item.get("COREDUMP_SIGNAL") and os.path.isfile(name) and os.path.getsize(name)>0:
                return "후속 덤프 저장 확인 · 실패 유닛 없음"
        return "현재 실패 유닛 없음 · 후속 덤프 저장 근거 대기"
    if state.get("ActiveState") != "active" or state.get("Result") != "success":
        return "서비스 정상 종료 또는 활성 근거 부족"
    if unit == "podman-restart.service":
        if set(running.values()) == set(ENDPOINTS) and all(readiness(n) for n in ENDPOINTS):
            return "모니터링 컨테이너 4종 응답 정상"
        return "모니터링 컨테이너 일부 미확인"
    if unit.startswith("user@"):
        detail = user_check(unit, "")
        if detail != "사용자 서비스 실패 0건":
            return detail
        if state.get("ActiveState")!="active" or state.get("Result")!="success":
            return "사용자 관리자 활성 상태 확인 필요"
        warning = read("journalctl", "-q", "-p", "warning", "--since=-30min", "-n", "2000", "-o", "json", "_SYSTEMD_UNIT="+unit, "_COMM=pasta")
        warning = production_rows(warning, validation)
        if warning is None or warning.strip():
            return "사용자 네트워크 경고 재확인 필요"
        recent = read("journalctl", "-q", "-u", unit, "-p", "err", "--since=-15min", "-n", "2000", "-o", "json",
                      "--output-fields=MESSAGE,_COMM,_PID,PRIORITY,CONTAINER_ID_FULL")
        return detail + (" · 최근 15분 서비스 오류 없음 · 성공 지연 별도" if user_journal_clear(production_rows(recent, validation)) else " · 최근 오류 재확인 필요")
    if unit == "rsyslog.service":
        recent = read("journalctl", "-q", "-u", unit, "-p", "warning", "--since=-24h", "-n", "1", "-o", "json")
        detail = delivery(16384)
        if recent is not None and not recent.strip() and detail.startswith("최근 5분 journal"):
            return "로컬 로그 전달 확인 · 24시간 경고 없음"
        return "16 KiB 이상 로그 전달 근거 대기 · 잘림 설정 확인 필요"
    return ""


def mount_origin(raw, digest):
    # 시간 상관관계는 조사 단서다. 자동 조치나 종결 권한을 부여하지 않는다.
    events = list(rows(raw))
    hit = [int(r["__REALTIME_TIMESTAMP"]) for r in events if r.get("_TRANSPORT") == "kernel"
           and isinstance(r.get("MESSAGE"), str) and hashlib.sha256(r["MESSAGE"].strip().encode()).hexdigest() == digest]
    if len(hit) != 1:
        return ""
    correlated = {}
    for row in events:
        service, cid = row.get("_SYSTEMD_USER_UNIT", ""), row.get("PODMAN_ID", "")
        if row.get("_COMM") != "podman" or not UNIT.fullmatch(service) or not CID.fullmatch(cid):
            continue
        delta = int(row["__REALTIME_TIMESTAMP"])-hit[0]
        event = row.get("PODMAN_EVENT")
        if (event == "create" and -500000 <= delta < 0) or (event == "init" and 0 < delta <= 500000):
            correlated.setdefault((service, cid), set()).add(event)
    candidates = [unit for (unit, cid), seen in correlated.items() if len(seen) == 2]
    return candidates[0] if len(candidates) == 1 else ""


def latency_detail(cid):
    if not CID.fullmatch(cid):
        return ""
    raw = read("journalctl", "-q", "--since=-15min", "-n", "801", "-o", "json",
               "--output-fields=MESSAGE", "_COMM=conmon", "CONTAINER_ID_FULL="+cid)
    if raw is None:
        return "최근 지연 기록 조회 불가"
    data = list(rows(raw))
    if len(data) != len(raw.splitlines()) or len(data) > 800:
        return "최근 지연 기록 일부 누락 · 재검증 필요"
    count = sum(isinstance(r.get("MESSAGE"), str) and r["MESSAGE"].strip() == "[perf] slow-api {" for r in data)
    return "같은 컨테이너 최근 15분 slow-api %d건 · 경로별 응답 시간 별도 확인" % count


def functional(req, running):
    unit = req.get("unit", "")
    stamp = int(req["at"])
    if req.get("latency"):
        return latency_detail(req["latency"])
    if unit == "rsyslog.service":
        return delivery()
    if unit.startswith("user@"):
        return user_check(unit, req.get("child"))
    if unit.startswith("systemd-coredump@"):
        data = read("journalctl", "-q", "-t", "systemd-coredump", "--since=@%d" % (stamp-60),
                    "--until=@%d" % (stamp+60), "-n", "20", "-o", "json",
                    "--output-fields=COREDUMP_COMM,COREDUMP_SIGNAL,COREDUMP_UNIT,_SYSTEMD_UNIT")
        matches = [row for row in rows(data) if row.get("_SYSTEMD_UNIT") == unit]
        if len(matches) == 1:
            name, sig = matches[0].get("COREDUMP_COMM"), matches[0].get("COREDUMP_SIGNAL")
            if isinstance(name, str) and COMM.fullmatch(name) and str(sig).isdigit():
                return "원본 프로세스 %s · 종료 신호 %s" % (name, sig)
        return "동일 덤프 유닛의 원본 프로세스·신호 근거 부족"
    if req.get("mount"):
        contexts = set()
        with open("/proc/self/mountinfo", encoding="utf8") as stream:
            for line in stream:
                if " - cgroup2 " in line:
                    contexts.update(re.findall(r"\b(?:fscontext|context|rootcontext|defcontext)=[^,\s]+", line))
        mode = (read("getenforce") or "").strip()
        mode = mode if mode in ("Enforcing", "Permissive", "Disabled") else "미확인"
        return "SELinux %s · 현재 마운트 네임스페이스 cgroup2 명시적 보안 컨텍스트 %d개 · 충돌 주체 확인 필요" % (mode, len(contexts))
    if "dnf-makecache.service" in (req.get("units") or []):
        return cache_check(stamp)
    if unit.startswith("libpod-conmon-") or unit == "podman-restart.service":
        targets = [v for k,v in running.items() if unit == "podman-restart.service" or unit == "libpod-conmon-"+k+".scope"]
        if not targets:
            return "Podman 대상 실행 정보 없음"
        return " · ".join(name+(" 응답 확인" if readiness(name) else " 응답 검증 실패") for name in sorted(targets)) or "준비 상태 미확인"
    return ""



def probe(request):
    ps = read("ps", "-eo", "comm=,unit=")
    processes = {}
    process_ids = {}
    for line in (ps or "").splitlines():
        pair = line.split()
        if len(pair) == 2 and COMM.fullmatch(pair[0]) and UNIT.fullmatch(pair[1]):
            processes.setdefault(pair[0], set()).add(pair[1])
        if len(pair) == 2 and COMM.fullmatch(pair[0]):
            scope_id = re.fullmatch(r"libpod-(?:conmon-)?([0-9a-f]{64})[.]scope", pair[1])
            if scope_id:
                process_ids.setdefault(pair[0], set()).add(scope_id[1])
    units = read("systemctl", "show", "--no-pager", "--all", "--property=Id,ActiveState,Requires,TriggeredBy", "*.service")
    graph = {}
    for block in (units or "").split("\n\n"):
        props = dict(row.split("=", 1) for row in block.splitlines() if "=" in row)
        name = props.get("Id", "")
        if UNIT.fullmatch(name):
            graph[name] = (props.get("ActiveState", ""), (props.get("Requires", "") + " " + props.get("TriggeredBy", "")).split())
    containers = {}
    running = {}
    available = False
    for tool in ("podman", "docker"):
        if not shutil.which(tool, path=PATH):
            continue
        data = read(tool, "ps", "-a", "--no-trunc", "--format", "{{.ID}} {{.Names}} {{.State}}")
        if data is not None:
            available = True
        for row in (data or "").splitlines():
            fields = row.split()
            if len(fields) >= 3 and CID.fullmatch(fields[0]) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", fields[1]):
                containers[fields[0]] = fields[1]
                if tool == "podman" and fields[2] == "running" and fields[1] in ENDPOINTS:
                    running[fields[0]] = fields[1]
    try:
        with open("/proc/stat", encoding="ascii") as stat:
            boot = next((int(line.split()[1]) for line in stat if line.startswith("btime ")), 0)
    except OSError:
        boot = 0
    result = []
    for req in request[:32]:
        stamp = int(req["at"])
        raw = read("journalctl", "--no-pager", "--quiet", "-n", "150", "-o", "json",
                   "--output-fields=MESSAGE,_SYSTEMD_UNIT,_COMM,CONTAINER_ID_FULL,_TRANSPORT,_SYSTEMD_USER_UNIT,PODMAN_ID,PODMAN_EVENT",
                   "--since=@%d" % (stamp-3), "--until=@%d" % (stamp+4))
        names, comms, ids = set(req.get("units") or []), set(), set(req.get("ids") or [])
        matches = 0
        for line in (raw or "").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            msg = row.get("MESSAGE")
            if not isinstance(msg, str) or hashlib.sha256(msg.strip().encode()).hexdigest() != req["hash"]:
                continue
            scope = row.get("_SYSTEMD_UNIT", "")
            if req["scope"] and scope != req["scope"]:
                continue
            matches += 1
            if isinstance(scope, str) and UNIT.fullmatch(scope):
                names.add(scope)
            comm = row.get("_COMM", "")
            if isinstance(comm, str) and COMM.fullmatch(comm):
                comms.add(comm)
            cid = row.get("CONTAINER_ID_FULL", "")
            if isinstance(cid, str) and CID.fullmatch(cid):
                ids.add(cid)
        procs = {u for comm in comms for u in processes.get(comm, ())}
        names.update(procs)
        for comm in comms:
            ids.update(process_ids.get(comm, ()))
        states, deps = [], []
        for name in sorted(names)[:5]:
            if name in graph:
                state, links = graph[name]
                states.append(name+"="+state)
                deps.extend(x for x in links if graph.get(x, ("",))[0] == "failed")
        related = sorted({link for name in names if name in graph for link in graph[name][1] if UNIT.fullmatch(link)})[:8]
        owners = sorted(comm for comm, services in processes.items() if services & names)[:6]
        try:
            detail = functional(req, running)
            if req.get("mount"):
                candidate = mount_origin(raw, req.get("hash"))
                if candidate:
                    detail += " · 생성과 초기화 사이에 경고가 관측된 작업 " + candidate
        except (ValueError, TypeError, OSError, KeyError):
            detail = "기능 확인 불가"
        proof = ""
        unit = req.get("unit","")
        if not req.get("child") and (unit in ("rsyslog.service","podman-restart.service") or re.fullmatch(r"user@[0-9]+[.]service|systemd-coredump@[0-9]+-[0-9]+-[0-9]+[.]service", unit)):
            try:
                proof = service_proof(unit, running, int(req["at"]), req.get("validation"))
            except (TypeError, KeyError, ValueError, OSError):
                proof = "기능 검증 자료 부족"
        result.append(dict(proof=proof, detail=detail, related=related, owners=owners, boot=boot, journal=raw is not None, matches=matches, ps=ps is not None,
                           runtime=available, systemd=units is not None, comm=sorted(comms)[:3],
                           processes=sorted(procs)[:4], states=states, deps=sorted(set(deps))[:3],
                           containers=sorted({containers[x] for x in ids if x in containers})[:4]))
    return result


def verify_pam():
    if not user_states():
        return None
    sessions = read("loginctl", "list-sessions", "--no-legend", "--no-pager")
    if not sessions or not all(len(line.split()) >= 3 for line in sessions.splitlines()):
        return None
    recent = read("journalctl", "-q", "--since=-3min", "-n", "1", "-o", "json", "--no-pager")
    if not recent or not json.loads(recent).get("__CURSOR"):
        return None
    failures = read("journalctl", "-q", "--since=-3min", "-o", "cat", "--no-pager", "_COMM=(sd-pam)", "_COMM=sd-pam")
    if failures is None or "Failed to release session" in failures:
        return None
    return ["session-"+line.split()[0]+".scope" for line in sessions.splitlines()]


def observed_checks(items):
    import pwd
    uid, gid = os.getenv("SUDO_UID", ""), os.getenv("SUDO_GID", "")
    if not uid.isdigit() or not gid.isdigit() or int(uid) == 0:
        return {}
    boot_id = open("/proc/sys/kernel/random/boot_id").read().strip()
    def user(*cmd):
        return read("setpriv", "--reuid="+uid, "--regid="+gid, "--clear-groups", "--no-new-privs",
                    "env", "-i", "PATH="+PATH, "LC_ALL=C", "TZ=UTC", "HOME="+pwd.getpwuid(int(uid)).pw_dir,
                    "XDG_RUNTIME_DIR=/run/user/"+uid, "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/"+uid+"/bus", *cmd)
    states = user_states()
    inventory = {}
    for line in (user("podman", "ps", "-a", "--no-trunc", "--format", "{{.ID}} {{.Names}} {{.Status}}") or "").splitlines():
        parts = line.split(None, 2)
        if len(parts)==3 and CID.fullmatch(parts[0]):
            inventory[parts[0]]=parts[1:]
    good = {name:key for key,(name,status) in inventory.items() if status.startswith("Up ") and status.endswith("(healthy)")}
    timers = user("systemctl", "--user", "list-units", "--all", "--no-legend", "--plain", "*.timer")
    pam = verify_pam()
    accepted = None
    if any(v.get("Kind") in ("root-denied", "reset", "ssh-write-reset") for v in items.values()):
        try:
            accepted = ssh_window()
        except (ValueError, KeyError, TypeError, OSError):
            pass
    ok = {}
    audit_cache = {}
    def check(q):
        unit,child,cid,kind,stamp=(q[k] for k in ("Unit","Child","Container","Kind","At"))
        if kind in ("timer","child") and unit!="user@"+uid+".service":
            return
        if kind in ("root-denied", "reset"):
            return ssh_proof(q, accepted, pam)
        if kind == "ssh-write-reset" and unit == "sshd.service" and accepted and read("sshd", "-t") == "":
            return "quiet"
        if kind == "timer-recovered" and unit == "kiki-keycloak-octavia-apply.service":
            return timer_recovered(unit,stamp)
        if kind in ("loki-query","loki-rates"):
            return loki_proof(q)
        if kind == "timer" and cid not in inventory and timer_retired(user, child, cid, stamp, states, inventory, good, timers):
            return "retired"
        if kind=="latency" and unit=="user@"+uid+".service" and q.get("Routes") and cid not in inventory and inventory:
            return deployment_proof(user,uid,cid,stamp,q["Routes"],good,audit_cache)
        if kind=="child":
            st=states.get(child,{})
            if st.get("Result")!="success" or st.get("ExecMainStatus")!="0":
                return
            key={"inactive":"ExecMainExitTimestamp","active":"ActiveEnterTimestamp"}.get(st.get("ActiveState"))
            if not key:
                return
            dt=datetime.datetime.strptime(st[key],"%a %Y-%m-%d %H:%M:%S UTC").replace(tzinfo=datetime.timezone.utc).timestamp()
            if st.get("Type")=="oneshot":
                started=datetime.datetime.strptime(st["ExecMainStartTimestamp"],"%a %Y-%m-%d %H:%M:%S UTC").replace(tzinfo=datetime.timezone.utc).timestamp()
                if stamp<started<=dt<=time.time() and st.get("ActiveState")=="inactive":
                    return "oneshot"
                return
            if stamp<dt<=time.time():
                return "success"
        if kind in ("timer","latency") and cid in inventory:
            name,status=inventory[cid]
            if kind=="latency" and good.get(name)==cid and q.get("Routes") and route_samples(cid,stamp,q["Routes"]):
                return "timing:"+cid
            if (kind=="latency" and name=="terminal-lab-app" and good.get(name)==cid and
                    q.get("RouteSince",0)>0 and unit=="user@"+uid+".service"):
                return route_proof(user,good,cid,q["RouteSince"],stamp)
            if kind=="timer":
                if timers is None or child[:-8]+".timer" in timers or child in states:
                    if child in states and states[child].get("Result")=="success" and states[child].get("ActiveState")=="inactive" and good.get(name)==cid and timers and child[:-8]+".timer" in timers:
                        return cid
                    return
            match=re.fullmatch(r"(.+)-(?:(?:pre|before-?)[a-zA-Z0-9_.-]+|olddrs)",name)
            if match and (status.startswith("Exited (0) ") or status=="Created (reset)") and match[1] in good:
                return good[match[1]]
        if kind=="session" and pam and unit not in pam:
            return "gone"
        if kind=="dbus" and pam and read("systemctl","is-active","dbus-broker.service")=="active\n":
            log=read("journalctl","-q","-u","dbus-broker.service","--since=-30min","-o","cat")
            if log is not None and "ReleaseSession" not in log:
                return "clear"
        if kind=="bridge" and pam and re.fullmatch(r"run-u[0-9]+\.service",unit):
            hist=read("journalctl","-q","-u",unit,"--since=@"+str(stamp-3),"--until=@"+str(stamp+3),"-o","cat")
            if hist and "Started systemd-stdio-bridge " in hist and unit+": Failed with result" in hist and read("systemctl","show","-p","LoadState","--value",unit)=="not-found\n":
                return "ended"
        if kind=="cache" and cache_check(stamp).startswith("DNF 장애 이후 정상 종료"):
            return "cache"
        if kind=="monitor":
            names=set((read("podman","ps","--format","{{.Names}}") or "").splitlines())
            if names.issuperset(ENDPOINTS) and all(readiness(n) for n in ENDPOINTS):
                return "ready"
    for key,q in items.items():
        try:
            result=check(q)
            if result:
                ok[key]=boot_id+":"+result
        except (ValueError,KeyError,TypeError,OSError,IndexError,http.client.HTTPException):
            continue
    return ok

if __name__ == "__main__" and sys.argv[1] == "reconcile":
    print(json.dumps(observed_checks(json.loads(base64.b64decode(sys.argv[2])))))
elif __name__ == "__main__" and sys.argv[1] == "verify-pam":
    print(json.dumps(verify_pam()))
elif __name__ == "__main__":
    print(json.dumps(probe(json.loads(base64.b64decode(sys.argv[1])))))
