"""유닛 없는 과거 호스트 진단의 원본 대조와 읽기 전용 후속 검사."""
import base64
import datetime
import pathlib


def host_journal(boot, *args, limit=128):
    # --grep의 무결과와 읽기 실패를 구분하고 잘린 결과를 정상으로 쓰지 않는다.
    data = command("sudo", "-n", "journalctl", "-q", "-b", "--no-pager", "-o", "json",
                   "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_UID,_TRANSPORT,_COMM",
                   *args, *([] if any(a.startswith("--until=") for a in args) else ["-n",str(limit+1)]))
    rows = []
    for raw in data.splitlines():
        e = json.loads(raw)
        stamp = int(e["__REALTIME_TIMESTAMP"])
        if (e["_BOOT_ID"] != boot.replace("-", "") or not isinstance(e["MESSAGE"],str)
                or not 0 < stamp <= time.time_ns()//1000 or len(rows)>=limit):
            raise ValueError()
        rows.append((stamp,e))
    return rows


def history_window(boot, stamp):
    second = stamp//1000000
    return host_journal(boot,"--since=@"+str(second-1),"--until=@"+str(second+1),
                        "SYSLOG_IDENTIFIER=systemd","SYSLOG_IDENTIFIER=dbus-broker","SYSLOG_IDENTIFIER=systemctl")


def match_release(rows,stamp,uid):
    original = [e for ts,e in rows if ts==stamp]
    if len(original)!=1:
        return False
    r=original[0]
    if (r.get("_UID")!=uid or r.get("SYSLOG_IDENTIFIER")!="systemd" or r.get("_TRANSPORT")!="syslog"
            or r["MESSAGE"]!="pam_systemd(login:session): Failed to release session: Access denied"):
        return False
    denied = [ts for ts,e in rows if 0<stamp-ts<100000 and e.get("_COMM")=="dbus-broker" and
              re.fullmatch(r"A security policy denied :\d+\.\d+ to send method call /org/freedesktop/login1:org\.freedesktop\.login1\.Manager\.ReleaseSession to org\.freedesktop\.login1\.", e["MESSAGE"])]
    gone = [re.fullmatch(r"session-(\d+)\.scope: Deactivated successfully\.",e["MESSAGE"])
            for ts,e in rows if len(denied)==1 and denied[0]<=ts<=stamp and e.get("_UID")=="0" and e.get("_COMM")=="systemd"]
    ids = [m[1] for m in gone if m]
    return ids[0] if len(ids)==1 else None


def check_release(boot,stamps,uid):
    if command("systemctl","is-active","systemd-logind.service","dbus-broker.service").split()!=["active","active"]:
        return False
    live=[l.split() for l in command("loginctl","list-sessions","--no-legend","--no-pager").splitlines()]
    if not live or not any(len(s)>2 and s[1]==uid for s in live):
        return False
    for t in stamps:
        session=match_release(history_window(boot,t),t,uid)
        if not session or any(s[0]==session for s in live):
            return False
    if not host_journal(boot,"--since=-5min","_SYSTEMD_UNIT=systemd-logind.service","-p","info",limit=900):
        return False
    recent=host_journal(boot,"--since=-30min","SYSLOG_IDENTIFIER=systemd","_UID="+uid,"-p","err")
    denials=host_journal(boot,"--since=-30min","_COMM=dbus-broker","-p","warning")
    return not any(re.search(r"ReleaseSession|Failed to release session",r["MESSAGE"]) for _,r in recent+denials)


def match_pipe(rows,stamp,uid):
    originals=[e for ts,e in rows if ts==stamp]
    if len(originals)!=1:
        return False
    r=originals[0]
    if (r.get("_UID")!=uid or r.get("SYSLOG_IDENTIFIER")!="systemctl" or r.get("_TRANSPORT")!="journal"
            or r["MESSAGE"]!="Failed to print table: Broken pipe"):
        return False
    return any(0<ts-stamp<100000 and e.get("_UID")==uid and e.get("_COMM")=="systemd"
               and e["MESSAGE"]=="tlcs-portal-web-health.service: Skipped due to 'exec-condition'." for ts,e in rows)


def check_pipe(boot,stamps,uid):
    if not all(match_pipe(history_window(boot,t),t,uid) for t in stamps):
        return ""
    return web_timer(boot,uid)


def web_timer(boot,uid):
    if host_journal(boot,"--since=-5min","SYSLOG_IDENTIFIER=systemctl","_UID="+uid,"-p","err"):
        return ""
    unit="tlcs-portal-web-health"
    if command("systemctl","--user","is-active",unit+".timer").strip()!="active":
        return ""
    state=command("systemctl","--user","show",unit+".service","-p","ExecCondition,Result")
    if ("timers=$(/usr/bin/systemctl --user list-timers --no-legend --no-pager)" not in state
            or "Result=exec-condition" not in state or "code=exited ; status=1" not in state):
        return ""
    cid,health,logs=command("podman","inspect","--format","{{.Id}} {{.State.Health.Status}} {{json .State.Health.Log}}","terminal-lab-web").split(None,2)
    if not re.fullmatch("[0-9a-f]{64}",cid) or health!="healthy":
        return ""
    last=json.loads(logs)[-2:]
    if len(last)!=2 or any(v["ExitCode"]!=0 for v in last):
        return ""
    ends=[datetime.datetime.fromisoformat(e["End"][:19]+"+00:00").timestamp() for e in last if e["End"].endswith("Z")]
    if len(ends)!=2 or not 0<=time.time()-ends[1]<90 or not 10<=ends[1]-ends[0]<90:
        return ""
    timers=command("systemctl","--user","list-timers","--no-legend","--no-pager")
    return cid if re.search(r"\b"+cid+r"-[a-f0-9]+\.timer\b",timers) else ""


def clock_state(boot,cpu):
    def value(path):
        return pathlib.Path(path).read_text().strip()
    if (value("/sys/devices/system/clocksource/clocksource0/current_clocksource")!="kvm-clock"
            or value("/proc/sys/kernel/tainted")!="0"
            or command("timedatectl","show","--property=NTPSynchronized","--value").strip()!="yes"):
        return {}
    kernel=host_journal(boot,"--since=-25h","_TRANSPORT=kernel",limit=4096)
    if (not kernel or min(t for t,_ in kernel)>(time.time()-86400)*1e6
            or any(re.search(r"rcu:|rcu[_a-z ]*stall|clocksource:|hrtimer:|lockup|watchdog: BUG|kernel panic|blocked for more than|callbacks suppressed",r["MESSAGE"],re.I)
                   for _,r in kernel)):
        return {}
    out={"clock":True,"cpu":cpu}
    if cpu>=0:
        irq={v[0]:int(v[cpu+1]) for v in map(str.split,value("/proc/softirqs").splitlines()[1:]) if v and v[0] in ("TIMER:","RCU:")}
        ticks=next(x for x in value("/proc/stat").splitlines() if x.startswith("cpu%d "%cpu)).split()[1:]
        out.update(timer=irq["TIMER:"],rcu=irq["RCU:"],cpuTime=sum(map(int,ticks[:8])),steal=int(ticks[7]))
    return out


def host_checks(encoded,boot):
    requests=json.loads(base64.b64decode(encoded,validate=True))
    out={}
    uid=str(os.getuid())
    for key,q in requests.items():
        row={"at":int(time.time())}
        if q.get("User"):
            out[key]=user_checks(boot,uid,q,row)
            continue
        try:
            if not host_journal(boot,"--since=-90sec","_COMM=sshd-session",limit=400):
                continue
            if q["Pipe"]:
                row["web"]=check_pipe(boot,q["Pipe"],uid)
            if q["Release"]:
                row["released"]=check_release(boot,q["Release"],uid)
            row.update(clock_state(boot,q["CPU"]))
        except (OSError,KeyError,ValueError,TypeError,IndexError,StopIteration,AttributeError,subprocess.SubprocessError):
            pass
        out[key]=row
    return out
