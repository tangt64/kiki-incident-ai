"""사용자 관리자의 상태와 하위 작업 결과를 분리한다. 모든 조회 대상은 고정 목록이다."""
MANAGER_TIMERS = {
    "guard":"terminal-lab-key-guard",
    "backup":"terminal-lab-backup-watch",
    "deploy":"terminal-lab-deployment-cleanup",
    "health":"terminal-lab-health-recovery",
    "verify":"tlcs-v21-health",
    "scratch":"terminal-lab-backup-guard",
    "missions":"tlab-minute-missions",
    "capo":"ki2-capo-common",
    "expire":"ki2-play-b3",
    "play":"ki2-b4-expire",
}


def manager_response():
    state = dict(line.split("=",1) for line in command(
        "systemctl","show","user@1002.service","-p","Result,InvocationID,SubState,ActiveState").splitlines())
    if (state["ActiveState"],state["SubState"],state["Result"]) != ("active","running","success"):
        return ""
    http = command("curl","-q","--noproxy","*","--max-time","2","--resolve",
                   "www.terminal-lab.kr:443:127.0.0.1","-s","-o","/dev/null",
                   "-w","%{response_code} %{size_download} %{content_type}",
                   "https://www.terminal-lab.kr/api/service-status")
    if not re.fullmatch("200 [1-9][0-9]* application/json.*",http):
        return ""
    return state["InvocationID"]


def timer_results(codes):
    selected={name:code for code,name in MANAGER_TIMERS.items() if code in codes}
    if not selected:
        return {}
    records=command("systemctl","--user","show","-p",
                    "Id,LoadState,ActiveState,Result,ExecMainStatus,ExecMainExitTimestampMonotonic",
                    *[name+ext for name in selected for ext in (".service",".timer")])
    by_name={}
    for block in records.strip().split("\n\n"):
        r=dict(line.split("=",1) for line in block.splitlines())
        by_name[r["Id"]]=r
    out={}
    now=time.time()
    mono=time.monotonic()
    for name,code in selected.items():
        job=by_name.get(name+".service",{})
        timer=by_name.get(name+".timer",{})
        if (job.get("LoadState")=="loaded" and job.get("ActiveState")=="inactive"
                and job.get("Result")=="success" and job.get("ExecMainStatus")=="0"
                and timer.get("ActiveState")=="active" and timer.get("LoadState")=="loaded"):
            last=int(job["ExecMainExitTimestampMonotonic"])/1000000
            if 0<last<=mono and mono-last<7200:
                out[code]=int(now-(mono-last))
    return out


def live_backends():
    # 운영 게시판, 두 앱 및 웹을 모두 확인한다. 후보 웹의 단독 상태로 판단하지 않는다.
    expected={"portal_app/portal1":"14000","portal_app/portal2":"14001",
              "portal_board/board-primary":"4000","portal_web/web":"8081"}
    fingerprint=[]
    for name in ("terminal-lab-proxy-a","terminal-lab-proxy-b"):
        raw=subprocess.check_output(["podman","exec","-i",name,"socat","-",
                                     "UNIX-CONNECT:/tmp/haproxy-runtime.sock"],
                                    input=b"show servers state\n",timeout=3,stderr=subprocess.DEVNULL).decode()
        found={}
        for z in map(str.split,raw.splitlines()):
            if len(z)<19:
                continue
            key=z[1]+"/"+z[3]
            if key in expected:
                if key in found or z[5:7]!=["2","0"] or z[18]!=expected[key]:
                    return ""
                found[key]=z[18]
                fingerprint.append(z[4]+":"+z[18])
            elif z[1] in ("portal_app","portal_board","portal_web") and z[5:7]==["2","0"]:
                return ""
        if found!=expected:
            return ""
    import hashlib
    return hashlib.sha256("|".join(fingerprint).encode()).hexdigest()


def retired(ids):
    if len(ids)!=1 or not re.fullmatch("[0-9a-f]{64}",ids[0]):
        return ""
    cid=ids[0]
    units=command("systemctl","--user","list-units","--all","--plain","--no-legend","--no-pager")
    if cid in units:
        return ""
    old,current=command("podman","inspect","--format",
                        "{{.Id}} {{.Name}} {{.State.Status}} {{.State.ExitCode}} {{.State.Health.Status}}",
                        cid,"terminal-lab-app-2-green1288").splitlines()
    old,current=old.split(),current.split()
    if (old[0]==cid and re.fullmatch("/?terminal-lab-app-2-green1288-prev[a-z0-9-]+",old[1])
            and old[2:4]==["exited","0"] and current[0]!=cid and current[2:]==["running","0","healthy"]):
        return cid
    return ""


def app_replacement(ids, row):
    import hashlib
    if not 0<len(ids)<=20 or any(not re.fullmatch("[a-f0-9]{64}",v) for v in ids):
        return
    names=["terminal-lab-app-green1288","terminal-lab-app-2-green1288"]
    # PORT 필드만 읽는다. 구형 이름만으로 판단하지 않는다.
    fmt='{{.Name}} {{.Id}} {{.Pod}} {{.State.Status}} {{.State.ExitCode}} {{.State.StartedAt.Unix}} {{.State.FinishedAt.Unix}} {{range .Config.Env}}{{if eq (index (split . "=") 0) "PORT"}}{{.}}{{end}}{{end}}'
    current=command("podman","inspect","--format",fmt,*names).splitlines()
    if len(current)!=2:
        return
    ports={}
    pods=set()
    for name,line,port in zip(names,current,["PORT=14000","PORT=14001"]):
        n,cid,pod,state,code,started,_,bind=line.split()
        if (name!=n or port!=bind or not re.fullmatch("[a-f0-9]{64}",pod) or state!="running"
                or command("podman","inspect","--format","{{.State.Health.Status}}",cid).strip()!="healthy"):
            return
        pods.add(pod)
        ports[port]=(cid,int(started),name)
    if len(pods)!=1:
        return
    old=command("podman","inspect","--format",fmt,*ids).splitlines()
    proofs={}
    for line in old:
        n,cid,pod,state,code,started,stopped,bind=line.split()
        if cid not in ids or bind not in ports or pod not in pods or state not in ("exited","created") or code!="0":
            continue
        active,since,name=ports[bind]
        if active==cid or not n.startswith(name+"-") or not 0<int(started)<int(stopped):
            continue
        proofs[cid]=[int(started),int(stopped),since]
    row["retiredApps"]=proofs
    row["generation"]=hashlib.sha256("\n".join(current).encode()).hexdigest()


def validation_session(q):
    cid,pod=q["SessionApp"],q["ValidationPod"]
    if any(not re.fullmatch("[a-f0-9]{64}",v) for v in (cid,pod)):
        return ""
    def bound():
        return (command("podman","inspect","--format","{{.Id}} {{.Pod}} {{.State.Status}}","tlcs-v21-app").split()==[cid,pod,"running"]
                and command("podman","port",cid,"4000/tcp").strip()=="127.0.0.1:18400")
    if not bound():
        return ""
    res=command("curl","-q","--noproxy","*","--max-time","2","-s","-o","/dev/null",
                "-w","%{response_code} %{content_type} %{time_total}","http://127.0.0.1:18400/api/auth/session")
    return cid if re.fullmatch("200 application/json(; charset=utf-8)? 0[.][0-9]+",res) and bound() else ""


def manager_checks(row,q):
    codes=q.get("Services") or []
    checks={"invocation":manager_response,"timers":lambda:timer_results(codes)}
    if q.get("SessionApp"):
        checks["session"]=lambda:validation_session(q)
    if q.get("AppIDs"):
        checks["apps"]=lambda:app_replacement(q["AppIDs"],row)
    if q.get("AppIDs") or any(k in codes for k in ("proxy","backend","stopped")):
        checks["routes"]=live_backends
    if q.get("Stopped"):
        checks["retired"]=lambda:retired(q["Stopped"])
    if q.get("Follow"):
        checks["follow"]=lambda:verify_follow(q["Follow"],row)
    for name,check in checks.items():
        try:
            row[name]=check()
        except (OSError,ValueError,TypeError,KeyError,IndexError,StopIteration,AttributeError,subprocess.SubprocessError):
            continue
