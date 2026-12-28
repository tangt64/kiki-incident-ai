"""사용자 관리자에 섞인 과거 오류를 원인별로만 검증한다."""
def user_bus(boot,uid):
    if command("systemctl","--user","is-active","dbus-broker.service").strip()!="active":
        return False
    reply=command("busctl","--user","--no-pager","call","org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","GetId")
    recent=host_journal(boot,"--since=-1h","_UID="+uid,"_COMM=dbus-broker","-p","warning")
    return bool(re.fullmatch(r's "[a-f0-9]{32}"',reply.strip())) and not recent


def user_web(boot,uid,stamps):
    rows=command("sudo","-n","journalctl","-b","-q","--no-pager","--since=-60h","-n","501",
                 "-o","json","SYSLOG_IDENTIFIER=systemctl","_UID="+uid,"PRIORITY=3",
                 "--output-fields=_SYSTEMD_USER_UNIT,MESSAGE")
    found=set()
    for line in rows.splitlines():
        r=json.loads(line)
        if r["_BOOT_ID"]==boot.replace("-","") and r.get("_SYSTEMD_USER_UNIT")=="tlcs-portal-web-health.service" and r["MESSAGE"]=="Failed to print table: Broken pipe":
            found.add(int(r["__REALTIME_TIMESTAMP"]))
    if len(set(stamps))!=len(stamps) or not set(stamps)<=found:
        return ""
    return web_timer(boot,uid)


def exit_unit(boot,uid,stamp,cid):
    if not re.fullmatch("[a-f0-9]{64}",cid):
        return
    second=stamp//1000000
    lines=command("sudo","-n","journalctl","-b","-q","--no-pager","--since=@"+str(second-1),"--until=@"+str(second+3),
                  "_COMM=conmon","_COMM=podman","_UID="+uid,"-o","json",
                  "--output-fields=_COMM,_SYSTEMD_USER_UNIT,MESSAGE,PODMAN_ID,PODMAN_EVENT,PODMAN_EXIT_CODE")
    events={}
    units=set()
    for line in lines.splitlines():
        e=json.loads(line)
        t=int(e["__REALTIME_TIMESTAMP"])
        if e["_BOOT_ID"]!=boot.replace("-",""):
            return
        if e["_COMM"]=="conmon" and t==stamp and "Failed to open cgroups file:" in e["MESSAGE"] and e["MESSAGE"].endswith("libpod-"+cid+".scope/container/memory.events"):
            kind="warning"
        elif e["_COMM"]=="podman" and e.get("PODMAN_ID")==cid and e.get("PODMAN_EVENT") in ("died","remove"):
            if e.get("PODMAN_EXIT_CODE")!="0":
                return
            kind=e["PODMAN_EVENT"]
        else:
            continue
        if kind in events:
            return
        events[kind]=t
        units.add(e["_SYSTEMD_USER_UNIT"])
    if (len(units)==1 and set(events)=={"warning","died","remove"}
            and stamp<events["died"]<=stamp+250000 and events["died"]<=events["remove"]<stamp+2000000):
        return units.pop()


def completed_job(boot,uid,stamp,cid):
    # 디스크 대기가 길 때는 시간 근접성만으로 추정하지 않고 수명주기 전체를 확인한다.
    if not re.fullmatch("[a-f0-9]{64}",cid):
        return
    second=stamp//1000000
    args=["sudo","-n","journalctl","-b","-q","--no-pager","-o","json","_UID="+uid]
    warning=command(*args,"_COMM=conmon","--since=@"+str(second),"--until=@"+str(second+1),
                    "--output-fields=_SYSTEMD_USER_UNIT,MESSAGE")
    rows=[e for e in map(json.loads,warning.splitlines()) if int(e["__REALTIME_TIMESTAMP"])==stamp]
    if len(rows)!=1 or rows[0]["_BOOT_ID"]!=boot.replace("-",""):
        return
    unit=rows[0]["_SYSTEMD_USER_UNIT"]
    msg=rows[0]["MESSAGE"]
    if (unit not in ("terminal-lab-osc.service","tlab-minute-missions.service") or
            not msg.startswith("conmon "+cid[:20]+" <nwarn>: Failed to open cgroups file: ") or
            not msg.endswith("libpod-"+cid+".scope/container/memory.events")):
        return
    entries=command(*args,"_COMM=podman","PODMAN_ID="+cid,"-n","25",
                    "--output-fields=_SYSTEMD_USER_UNIT,PODMAN_ID,PODMAN_EVENT,PODMAN_EXIT_CODE")
    times={}
    for e in map(json.loads,entries.splitlines()):
        name=e["PODMAN_EVENT"]
        if (e["_BOOT_ID"]!=boot.replace("-","") or e["_SYSTEMD_USER_UNIT"]!=unit or e["PODMAN_ID"]!=cid
                or name in times or name not in ("create","init","start","attach","died","remove")
                or name in ("died","remove") and e.get("PODMAN_EXIT_CODE")!="0"):
            return
        times[name]=int(e["__REALTIME_TIMESTAMP"])
    if (stamp-300000000<=times["create"]<=times["init"]<=times["start"]<=times["died"]<=times["remove"]<=stamp+180000000
            and times["create"]<=stamp<times["died"] and times["remove"]<=time.time_ns()//1000):
        return unit


def exited_jobs(boot,uid,exits):
    groups={}
    for cid,t in exits.items():
        unit=exit_unit(boot,uid,t,cid) or completed_job(boot,uid,t,cid)
        if unit not in ("terminal-lab-osc.service","tlab-minute-missions.service"):
            return False
        groups[unit]=max(groups.get(unit,0),t)
    for unit,last in groups.items():
        row=json.loads(command("sudo","-n","journalctl","-b","-q","--no-pager","-n","1","-o","json",
                               "_UID="+uid,"_COMM=podman","_SYSTEMD_USER_UNIT="+unit,"PODMAN_EVENT=died",
                               "--output-fields=PODMAN_EXIT_CODE,PODMAN_ID"))
        timestamp=int(row["__REALTIME_TIMESTAMP"])
        if (row["PODMAN_EXIT_CODE"]!="0" or row["PODMAN_ID"] in exits or row["_BOOT_ID"]!=boot.replace("-","")
                or not last<timestamp<=time.time_ns()//1000):
            return False
        if unit=="terminal-lab-osc.service":
            if command("systemctl","--user","is-active",unit).strip()!="active" or time.time()-timestamp/1e6>240:
                return False
        elif (command("systemctl","--user","is-active","tlab-minute-missions.timer").strip()!="active" or
              command("systemctl","--user","show",unit,"-p","Result","--value").strip()!="success" or time.time()-timestamp/1e6>4500):
            return False
    return bool(groups)


def current_web(name,expected=None):
    cid,health=command("podman","inspect","--format","{{.Id}} {{.State.Health.Status}}",name).split()
    if health!="healthy" or not re.fullmatch("[0-9a-f]{64}",cid) or expected and expected!=cid:
        return ""
    paths=["/"] if name=="terminal-lab-web" else ["/try/"]+["/try/"+s+"/" for s in ("c1","c2","c3","s1","s2","s3")]
    for path in paths:
        result=command("curl","-q","--noproxy","*","--max-time","2","--resolve","www.terminal-lab.kr:443:127.0.0.1","-s",
                       "-o","/dev/null","-w","%{response_code} %{size_download} %{content_type}","https://www.terminal-lab.kr"+path)
        if not re.fullmatch("200 [1-9][0-9]{3,} text/html.*",result):
            return ""
    return cid


def user_checks(boot,uid,q,row):
    if q["User"]!="user@"+uid+".service":
        return {}
    if q.get("Scoped") and uid=="1002":
        manager_checks(row,q)
    checks={"userBus":lambda:user_bus(boot,uid), "frontend":lambda:current_web("terminal-lab-web")}
    if q.get("Pipe"):
        checks["web"]=lambda:user_web(boot,uid,q["Pipe"])
    if q.get("Minute"):
        checks["minute"]=lambda:current_web("terminal-lab-minute",q["Minute"])
    if q.get("Exits"):
        checks["exits"]=lambda:exited_jobs(boot,uid,q["Exits"])
    for key,check in checks.items():
        try:
            row[key]=check()
        except (OSError,KeyError,ValueError,TypeError,IndexError,AttributeError,subprocess.SubprocessError):
            continue
    return row
