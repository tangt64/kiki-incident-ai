"""사용자 관리자의 상태와 하위 작업 결과를 분리한다. 모든 조회 대상은 고정 목록이다."""
MANAGER_TIMERS = {
    "guard":"terminal-lab-key-guard",
    "deploy":"terminal-lab-deployment-cleanup",
    "health":"terminal-lab-health-recovery",
    "verify":"tlcs-v21-health",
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
    out={}
    for code in ("scratch","retention","backup"):
        if code in codes:
            try:
                out[code]=checked_maintenance(code)
            except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError):
                continue
    selected={name:code for code,name in MANAGER_TIMERS.items() if code in codes}
    if not selected:
        return out
    records=command("systemctl","--user","show","-p",
                    "Id,LoadState,ActiveState,Result,ExecMainStatus,ExecMainExitTimestampMonotonic",
                    *[name+ext for name in selected for ext in (".service",".timer")])
    by_name={}
    for block in records.strip().split("\n\n"):
        r=dict(line.split("=",1) for line in block.splitlines())
        by_name[r["Id"]]=r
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
    if q.get("ResumeAt"):
        checks["resume"]=lambda:resume_proof(q["ResumeAt"])
    if q.get("Migrations"):
        checks["migrations"]=lambda:retired_moves(q["Migrations"])
    if "pgbackup" in codes:
        checks["backup"]=backup_proof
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


def retired_moves(ids):
    import uuid
    if not 0<len(ids)<=16 or len(set(ids))!=len(ids) or any(str(uuid.UUID(i))!=i for i in ids):
        return {}
    # Parameter content is restricted to canonical UUIDs. Only timestamps leave the node.
    sql="""SELECT a.target_id, floor(extract(epoch from a.created_at::timestamptz))::bigint
        FROM admin_audit_logs a
        JOIN cloud_vm_operation_history h ON a.target_id=h.instance_id AND h.kind='move'
          AND h.project_id=a.metadata_json::jsonb->>'projectId'
          AND h.operation_key=a.metadata_json::jsonb->>'operationId'
          AND h.job->>'requestId'=h.operation_key AND h.job->>'phase'='confirming'
        JOIN admin_audit_logs i ON i.id::text=a.metadata_json::jsonb->>'intentId'
          AND i.target_id=a.target_id AND i.target_type=a.target_type AND i.action='cloud_console.migration.intent'
          AND i.admin_user_id::text=h.job->>'userId' AND i.metadata_json::jsonb->>'operation'='confirm'
        WHERE a.target_type='cloud_console_vm' AND a.action='cloud_console.migration.retired_deleted'
          AND a.admin_username='system:kiki-incident-ai' AND a.metadata_json::jsonb->>'phase'='retired_deleted'
          AND i.created_at::timestamptz<(a.metadata_json::jsonb->>'deletedAt')::timestamptz
          AND (a.metadata_json::jsonb->>'deletedAt')::timestamptz<a.created_at::timestamptz
          AND a.metadata_json::jsonb->>'deleteRequest' ~ '^req-[0-9a-f-]{36}$'
          AND NOT EXISTS(SELECT 1 FROM cloud_vm_migration_jobs j WHERE j.instance_id=a.target_id::uuid)
          AND a.target_id IN ('"""+"','".join(ids)+"')"
    raw=command("podman","exec","-e","PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=1500 -c lock_timeout=250",
                "terminal-lab-postgres","sh","-ec",
                'exec psql -XAtq -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"', "audit",sql)
    rows=raw.splitlines()
    stamps={key:int(t) for key,t in (line.split("|") for line in rows)}
    return stamps if len(rows)==len(ids) and set(stamps)==set(ids) else {}


def private_artifact(p, directory=False):
    import stat
    st=p.lstat()
    if (st.st_uid!=os.getuid() or st.st_mode & 0o022 or
            not (stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode)):
        raise ValueError("unsafe file")
    return st


def maintenance_record(p):
    if private_artifact(p).st_size>65536:
        raise ValueError("size")
    return json.loads(p.read_bytes())


def backup_run(name):
    from datetime import datetime, timezone
    state=dict(line.split("=",1) for line in command(
        "env","LC_ALL=C","TZ=UTC","systemctl","--user","show",name+".service","-p",
        "Result,ActiveState,ExecMainCode,ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp").splitlines())
    if [state[k] for k in ("ActiveState","Result","ExecMainCode","ExecMainStatus")]!=["inactive","success","1","0"]:
        raise ValueError("no latest success")
    start,exit_at=(int(datetime.strptime(state["ExecMain"+k+"Timestamp"],"%a %Y-%m-%d %H:%M:%S UTC")
                       .replace(tzinfo=timezone.utc).timestamp()) for k in ("Start","Exit"))
    if not 0<start<=exit_at<=time.time():
        raise ValueError("time")
    return start,exit_at


def backup_proof():
    from datetime import datetime, timezone
    from pathlib import Path
    base=Path("/backup/postgres")
    if base.resolve()!=base or not os.path.ismount(base.parent):
        return 0
    start,end=backup_run("terminal-lab-postgres-backup")
    latest=max(p for p in base.glob("dual-read-*") if re.fullmatch("dual-read-[0-9]{8}T[0-9]{6}Z",p.name))
    private_artifact(latest,True)
    created=datetime.strptime(latest.name[10:],"%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp()
    if not start<=created<=end or (latest/"failed.json").exists():
        return 0
    done,verified=[maintenance_record(latest/(f+".json")) for f in ("completed","backup-verified")]
    size=private_artifact(latest/"before.dump.aesgcm").st_size
    completed=datetime.fromisoformat(done["completedAt"])
    if (completed.tzinfo and created<=completed.timestamp()<end+1 and done["source"]=="terminal-lab-postgres"
            and size==verified["encryptedBytes"]>0 and verified["snapshotTableCount"]>0
            and all(obj[k] is True for obj in (done,verified) for k in
                    ("authenticatedRoundtrip","catalogReadable","twoOriginalKeysPreserved"))):
        return start
    return 0

def checked_maintenance(code):
    from pathlib import Path
    from datetime import datetime
    state=Path.home()/".local/state/terminal-lab-backup-maintenance"
    if state.resolve()!=state:
        return 0
    private_artifact(state,True)
    name={"scratch":"guard","retention":"retention","backup":"watch"}[code]
    unit="terminal-lab-backup-"+name
    if command("systemctl","--user","is-active",unit+".timer").strip()!="active":
        return 0
    start,end=backup_run(unit)
    if code=="scratch":
        # During another maintenance job the guard exits 0 without performing a check.
        d=maintenance_record(state/"guard-status.json")
        if d["issues"]!=[] or not start<=d["checked"]<end+1 or time.time()-end>2100:
            return 0
    elif code=="retention":
        d=maintenance_record(state/"last-result.json")
        timestamp=datetime.fromisoformat(d["timeUtc"])
        if not (timestamp.tzinfo and start<=timestamp.timestamp()<end+1 and d["mode"]=="apply"
                and d["retentionDays"]==3 and d["freshBackup"] and len(d["selected"])==len(d["deleted"])):
            return 0
    else:
        p=state/"watch.json"
        d=maintenance_record(p)
        if not (start<=p.stat().st_mtime<end+1 and time.time()-end<=1800 and d["issues"]==[]
                and d["queue"]==[] and d["mailFailed"] is False and backup_proof()>time.time()-36*3600):
            return 0
    return start

def resume_proof(stamp):
    # Close only a specific failed historical resume. Never infer current timer state.
    from datetime import datetime, timezone
    from pathlib import Path
    day=datetime.fromtimestamp(stamp,timezone.utc).strftime("%Y%m%d")
    folder=Path.home()/"releases"/("backup-freeze-"+day)
    if folder.resolve()!=folder:
        return 0
    private_artifact(folder,True)
    failed,run,restore=[maintenance_record(folder/(name+".json")) for name in
                        ("resume-result.r1-failed","resume-result","fresh-restore-result")]
    def epoch(raw):
        t=datetime.fromisoformat(raw)
        if not t.tzinfo:
            raise ValueError("timestamp")
        return t.timestamp()
    finish=epoch(run["updatedAt"])
    proof=restore["proof"]
    verified=run["verified"]
    if (failed["status"]=="blocked" and failed["stage"]=="fresh-backup" and failed["error"]=="BACKUP_NOT_STARTED"
            and failed["timersResumed"] is False and int(epoch(failed["updatedAt"]))==stamp
            and run["status"]=="success" and run["stage"]=="monitoring-resumed" and run["timersResumed"] is True
            and re.fullmatch("dual-read-"+day+"T[0-9]{6}Z",run["freshBackup"])
            and epoch(run["backupAfter"])<=verified["end"]<=stamp<epoch(restore["finishedAt"])<=finish<=time.time()
            and restore["status"]=="success" and restore["encryptedInputsUnchanged"] is True
            and all(r["productionRestarted"] is False for r in (failed,run,restore))
            and verified["size"]>0 and verified["restore"] is True and proof["network"]=="none"
            and all(proof[k] is True for k in ("allTableCountsMatchSnapshot","credentialCiphertextDigestMatches","productionUnchanged"))
            and 0<failed["restoredTables"]==verified["tables"]==run["restoredTables"]==proof["tableCount"]):
        return int(finish)
    return 0
