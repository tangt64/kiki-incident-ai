"""Fixed, read-only child checks. No event text becomes a command or SQL."""
import hashlib


def _bound(ok):
    if not ok:
        raise ValueError("unverified follow-up")


def _rows(*filters, limit=160):
    fields = ("MESSAGE,CONTAINER_NAME,CONTAINER_ID_FULL,_SYSTEMD_USER_UNIT,_COMM,"
              "PODMAN_ID,PODMAN_NAME,PODMAN_EVENT,PODMAN_EXIT_CODE")
    data = command("sudo", "-n", "journalctl", "-b", "-q", "--no-pager", "-o", "json",
                   "--output-fields="+fields, "_UID=1002", *filters,
                   *([] if any(x.startswith("--until=") for x in filters) else ["--until=now"]))
    rows = [json.loads(line) for line in data.splitlines()]
    _bound(len(rows) <= limit)
    return rows


def _at(e):
    return int(e["__REALTIME_TIMESTAMP"])


def _window(ts, *args):
    t = ts//1000000
    return _rows("--since=@"+str(t-1), "--until=@"+str(t+2), *args, limit=320)


def _match(rows, ts):
    hits = [e for e in rows if _at(e)==ts]
    _bound(len(hits)==1)
    return hits[0]


def _finger(q, *ids):
    return hashlib.sha256(json.dumps([q,*ids],sort_keys=True).encode()).hexdigest()


def _instance(name):
    state=command("podman","inspect","--format","{{.Id}} {{.State.Status}} {{.State.StartedAt.Unix}}",name).split()
    _bound(len(state)==3 and re.fullmatch("[0-9a-f]{64}",state[0]) and state[1]=="running")
    return state[0],int(state[2])


def _psql(name, port, query):
    # No shell interpolation of data from the journal or the request.
    script='exec psql -X -A -t -v ON_ERROR_STOP=1 -p "$1" -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-${POSTGRES_USER:-postgres}}" -c "$2"'
    options="PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=1500 -c lock_timeout=500"
    result=command("podman","exec","-e",options,name,"sh","-c",script,"sh",port,query)
    _bound(result.strip()=="t")


def _database(name,port,targets,pat,query):
    ident=_instance(name)
    cid,since=ident
    stamps=targets[cid]
    _bound(since*1000000<min(stamps))
    recent=_rows("CONTAINER_ID_FULL="+cid,"--since=-1h",limit=600)
    _bound(not any(re.search(pat,r["MESSAGE"]) for r in recent))
    _psql(cid,port,query)
    _bound(ident==_instance(name))
    return ident


def _dbcheck(code, targets):
    common="select not pg_is_in_recovery() and not exists(select 1 from pg_stat_activity where wait_event_type='Lock')"
    if code=="db-role":
        valid = common+" and not exists(select 1 from pg_roles where rolname='root') and current_user<>'root'"
        roles=("terminal-lab-postgres","tlcs400-db")
        active = {cid:name for name in roles for cid,_ in [_instance(name)]}
        _bound(set(targets)<=set(active))
        return [_database(active[cid],"5432",targets,'FATAL: .*role "root"',valid) for cid in sorted(targets)]
    if code=="db-query":
        # The two ad-hoc queries are on distinct PostgreSQL servers.
        main=_instance("tlcs-public-db470")[0]
        _bound(set(targets)=={main,"journal"} and len(targets["journal"])==1 and len(targets[main])==2)
        ts=targets["journal"][0]
        exam=_instance("poorexam-v23-db")[0]
        ev=_window(ts,"CONTAINER_ID_FULL="+exam)
        msg=_match(ev,ts)["MESSAGE"]
        _bound("function jsonb_object_length(jsonb) does not exist" in msg and
               any("FROM exam.poor_exam_records " in e["MESSAGE"] for e in ev))
        current=_window(targets[main][0],"CONTAINER_ID_FULL="+main)
        _bound('column "unit" does not exist' in _match(current,targets[main][0])["MESSAGE"] and
               "select course_id,unit from tlcs_sessions where " in _match(current,targets[main][1])["MESSAGE"])
        return [_database("tlcs-public-db470","15460",targets,'column "unit" does not exist',
                          "select count(*)<=1 from (select course_id,current_unit from public.tlcs_sessions limit 1) as s"),
                _database("poorexam-v23-db","15424",{exam:[ts]},'function jsonb_object_length',
                          "select count(*)>=0 from (select payload from exam.poor_exam_records limit 1) as e cross join lateral jsonb_object_keys(case when jsonb_typeof(payload)='object' then payload else '{}'::jsonb end)")]
    if code=="timeout":
        cid=_instance("terminal-lab-postgres")[0]
        _bound(set(targets)=={cid} and len(targets[cid])==1)
        ts=targets[cid][0]
        records=_window(ts,"CONTAINER_ID_FULL="+cid)
        msg=_match(records,ts)["MESSAGE"]
        pid=re.search(r"\[([0-9]+)\] ERROR:  canceling statement due to statement timeout",msg)[1]
        follow=[v["MESSAGE"] for v in records if ts<_at(v)<ts+50000]
        _bound(len(follow)>=3 and ("["+pid+"] STATEMENT:  WITH admins AS ") in follow[0]
               and "type='pg_backup_guard'" in follow[1] and "INSERT INTO user_notifications" in follow[2]
               and '"backup": "db"' in follow[1])
        _bound(timer_results(["backup"])["backup"]>ts//1000000)
        start=datetime.datetime.fromtimestamp(ts/1000000,datetime.timezone.utc)
        stamp=start.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        date=(start+datetime.timedelta(hours=9)).strftime("%Y-%m-%d")
        sql=common+""" and exists(select 1 from user_notifications where type='pg_backup_guard'
            and metadata_json::jsonb->>'backup'='recovered-db'
            and metadata_json::jsonb->>'day' like '%s-%%' and created_at::timestamptz > '%s'::timestamptz
            and created_at::timestamptz <= now())"""%(date,stamp)
        return _database("terminal-lab-postgres","5432",targets,"statement timeout",sql)
    if code=="sweep":
        _bound(set(targets)=={"journal"} and len(targets["journal"])==1)
        ts=targets["journal"][0]
        cid=_instance("terminal-lab-app")[0]
        _bound("stale action sweep completed" in _match(_window(ts,"CONTAINER_ID_FULL="+cid),ts)["MESSAGE"])
        _psql("terminal-lab-postgres","5432",common+" and not exists(select 1 from cloud_console_actions where status in ('running','uncertain'))")
        rows=_rows("CONTAINER_ID_FULL="+cid,"--since=-1h",limit=500)
        sweeps=[r for r in rows if "stale action sweep completed" in r["MESSAGE"]]
        _bound(sweeps and _at(sweeps[-1])>ts and "failed: 0 }" in sweeps[-1]["MESSAGE"])
        return cid
    raise ValueError()

def _recent(filters,pattern,limit=120):
    # journalctl --grep exits 1 on empty results, never accept unreadable journals.
    args=["sudo","-n","journalctl","-q","-b","--no-pager","--since=-1h","-o","json","--output-fields=MESSAGE",
          "_UID=1002","-n",str(limit+1),"--grep="+pattern,*filters]
    result=subprocess.run(args,capture_output=True,timeout=5)
    _bound(not result.stderr and result.returncode in (0,1))
    if result.returncode==1:
        _bound(not result.stdout and command("sudo","-n","journalctl","-b","-q","--since=-90sec","-n","1","-o","json","--output-fields=_COMM","_UID=1002").strip())
        return []
    found=[json.loads(line) for line in result.stdout.splitlines()]
    _bound(0<len(found)<=limit)
    return found


def _retired_app(cid,stamps):
    _bound(re.fullmatch("[a-f0-9]{64}",cid))
    fmt="{{.Name}} {{.State.Status}} {{.State.StartedAt.Unix}} {{.State.FinishedAt.Unix}} {{.State.OOMKilled}}"
    name,state,start,end,oom=command("podman","inspect","--format",fmt,cid).split()
    _bound(state=="exited" and oom=="false")
    if max(stamps)>=int(end)*1000000:
        _bound(int(end)==max(stamps)//1000000)
        _bound(any(r.get("PODMAN_EVENT")=="died" and r.get("PODMAN_EXIT_CODE")=="0" and _at(r)>max(stamps)
                   for r in _window(max(stamps),"PODMAN_ID="+cid)))
    sample={}
    app_replacement([cid],sample)
    _bound(cid in sample["retiredApps"] and sample["retiredApps"][cid][2]>max(stamps)//1000000)
    return sample["generation"],int(start)


def _status_frame(cid,ts):
    rows=_window(ts,"CONTAINER_ID_FULL="+cid)
    i=rows.index(_match(rows,ts))
    _bound(i>=9)
    frame=rows[i-9:i+1]
    m=[v["MESSAGE"].strip() for v in frame]
    _bound(ts-_at(frame[0])<100000 and m[0]=="[perf] slow-api {" and m[-1]=="}"
           and m[4:7]==["method: 'GET',","path: '/api/service-status',","status: 200,"]
           and re.fullmatch(r"ms: [0-9]+,",m[7]) and m[8].startswith("dbPool: "))


def _observation(targets):
    stamps=targets["journal"]
    _bound(set(targets)=={"journal"} and 0<len(stamps)<=8)
    expired=[]
    timer="terminal-lab-health-recovery.service"
    for ts in stamps:
        group=_window(ts)
        row=_match(group,ts)
        if row["MESSAGE"].strip()=="conmon observation failed":
            _bound(row["_SYSTEMD_USER_UNIT"]==timer and
                   any(r.get("_SYSTEMD_USER_UNIT")==timer and "conmon_watch.py" in r.get("MESSAGE","") for r in group))
        else:
            cid=re.fullmatch(r"([0-9a-f]{64})-[a-f0-9]{16}\.service",row["_SYSTEMD_USER_UNIT"])[1]
            _bound("can only create exec sessions on running containers" in row["MESSAGE"])
            _retired_app(cid,[ts])
            expired.append(cid)
    _bound(timer_results(["health"])["health"]>max(stamps)//1000000)
    _bound(not _rows("_SYSTEMD_USER_UNIT="+timer,"--since=-1h","PRIORITY=3",limit=12))
    # A zero systemd exit alone does not prove the observation succeeded.
    logs=_rows("_SYSTEMD_USER_UNIT="+timer,"--since=-1h",limit=500)
    _bound(not any("conmon observation failed" in r["MESSAGE"] for r in logs))
    return expired


def _login(cid=None):
    args=["curl","-q","--noproxy","*","-fsS","--max-time","2","-D","-","-o","/dev/null"]
    if cid:
        raw=command("podman","exec",cid,*args,"http://127.0.0.1:8081/login")
    else:
        raw=command(*args,"--resolve","www.terminal-lab.kr:443:127.0.0.1","https://www.terminal-lab.kr/login")
    _bound(" 200" in raw.splitlines()[0] and len(re.findall("(?im)^expires: ",raw))==1 and "no-store" in raw)


def _webcheck(code,targets):
    stamps=[t for ts in targets.values() for t in ts]
    if code=="sandbox":
        _bound(len(targets)==2 and timer_results(["missions"])["missions"]>max(stamps)//1000000)
        cid=_instance("terminal-lab-minute")[0]
        links=json.loads(command("podman","exec",cid,"cat","/srv/minute/state/current/links.json"))["links"]
        _bound("x-sandbox" not in json.dumps(links) and set(links)>={"home","s1","s2","s3","c1","c2","c3"})
        _bound(current_web("terminal-lab-minute",cid)==cid)
        return [cid,links]
    routes=live_backends()
    _bound(routes)
    if code=="expires":
        cid=_instance("terminal-lab-v3-nginx")[0]
        _bound(set(targets)=={cid})
        active=_instance("terminal-lab-web")[0]
        for target in (cid,active,None):
            _login(target)
        return [routes,cid,active]
    if code=="tls":
        _bound(not _recent(["CONTAINER_NAME=terminal-lab-proxy-a","CONTAINER_NAME=terminal-lab-proxy-b"],
                            "^127[.]0[.]0[.]1:[0-9]+ .*https_in/1: SSL handshake failure"))
        _bound(manager_response())
        return [routes,_instance("terminal-lab-proxy-a"),_instance("terminal-lab-proxy-b")]
    if code=="tcp":
        _bound(command("systemctl","--user","is-active","terminal-lab-pod.service")=="active")
        _bound(not _recent(["_COMM=pasta"],"^Flow [0-9]+ .*"))
        _bound("pasta" in command("ss","-ltpn","sport = :443") and manager_response())
        return routes
    if code=="fragment":
        _bound(len(stamps)<=6)
        for cid,ts in targets.items():
            _retired_app(cid,ts)
            for stamp in ts:
                _status_frame(cid,stamp)
        _bound(manager_response())
        return routes
    if code=="exec":
        return [routes,_observation(targets)]
    if code=="exit":
        _bound(len(targets)==1)
        cid=next(iter(targets))
        generation,start=_retired_app(cid,stamps)
        _bound(start*1000000>max(stamps))
        return [routes,generation,cid]
    raise ValueError()

def _paths(cid,stamps,name):
    paths=set()
    _bound(0<len(stamps)<=60 and len(set(t//1000000 for t in stamps))<=8)
    windows={}
    for ts in stamps:
        sec=ts//1000000
        if sec not in windows:
            windows[sec]=_window(ts,"CONTAINER_ID_FULL="+cid)
        group=windows[sec]
        hit=_match(group,ts)
        _bound(hit["CONTAINER_NAME"]==name)
        pos=group.index(hit)
        j=max(i for i in range(max(0,pos-9),pos+1) if group[i]["MESSAGE"].strip()=="[perf] slow-api {")
        frame=group[j:j+10]
        m=[v["MESSAGE"].strip() for v in frame]
        _bound(len(m)==10 and m[9]=="}" and _at(frame[-1])-_at(frame[0])<100000 and m[4]=="method: 'GET',"
               and m[6] in ("status: 200,","status: 304,") and m[8].startswith("dbPool: "))
        paths.add(re.fullmatch("path: '/api/(quota-status|written-exams|lab-exams|admin/lab-exams|service-status|courses)',",m[5])[1])
    return paths


def _active_requests(port,paths,t):
    # Only public aggregate metadata for existing requests. No replay of user actions.
    _bound(paths and paths<={"lab-exams","admin/lab-exams","written-exams","quota-status"})
    pat="portal_app/portal"+port+" .+GET (https://www[.]terminal-lab[.]kr)?/api/(lab-exams|admin/lab-exams|written-exams|quota-status)[ ?]"
    raw=subprocess.check_output(["sudo","-n","journalctl","-q","-b","-r","--no-pager","-o","json",
        "_UID=1002","CONTAINER_NAME=terminal-lab-proxy-a","CONTAINER_NAME=terminal-lab-proxy-b",
        "--output-fields=MESSAGE","--since=@"+str(t+1),"--grep="+pat,"-n","32"],timeout=7,stderr=subprocess.DEVNULL)
    seen={k:[] for k in paths}
    for line in raw.splitlines():
        v=json.loads(line)
        m=re.search(r"portal_app/portal"+port+r" [0-9/-]+/(-?[0-9]+) ([0-9]{3}) .*GET (?:https://www[.]terminal-lab[.]kr)?/api/([a-z/-]+)[ ?]",v["MESSAGE"])
        _bound(m and 0<=time.time()-_at(v)/1e6<=86400)
        key=m[3]
        if key in seen:
            seen[key].append(m[2] in ("200","304") and 0<=int(m[1])<1000)
    _bound(all(len(ok)>=2 and ok[0] and sum(ok[:3])>=2 for ok in seen.values()))


def _latencies(q,row):
    proofs={}
    _bound(row.get("routes") and row.get("generation"))
    for cid,stamps in q["Targets"].items():
        retired=row["retiredApps"].get(cid)
        if retired and retired[0]<=min(stamps)//1000000:
            continue  # Original retirement check already covers these.
        try:
            name="terminal-lab-app-2-green1288"
            paths=_paths(cid,stamps,name)
            if retired:
                _bound(retired[1]>max(stamps)//1000000 and retired[2]>max(stamps)//1000000)
            else:
                active=_instance(name)
                _bound(active[0]==cid and active[1]<min(stamps)//1000000)
                _active_requests("2",paths,max(stamps)//1000000)
                _bound(_instance(name)==active)
            proofs[cid]=_finger(q,cid,sorted(paths),row["generation"])
        except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,subprocess.SubprocessError):
            continue
    return proofs


def _input_results(targets):
    result=[]
    for prefix,times in targets.items():
        _bound(re.fullmatch("[a-f0-9]{20}",prefix))
        first,last=min(times),max(times)
        rows=_window(first,"_COMM=conmon")
        unit=_match(rows,first)["_SYSTEMD_USER_UNIT"]
        cid=re.fullmatch("libpod-conmon-("+prefix+"[a-f0-9]{44})[.]scope",unit)[1]
        events=_rows("PODMAN_ID="+cid,"--since=@"+str(first//1000000-600),
                     "--until=@"+str(last//1000000+600),limit=400)
        start=None
        intervals=[]
        for r in events:
            if r["PODMAN_EVENT"]=="exec":
                _bound(start is None)
                start=_at(r)
            elif r["PODMAN_EVENT"]=="exec_died" and start is not None:
                if r["PODMAN_EXIT_CODE"]=="0":
                    intervals.append((start,_at(r)))
                start=None
        _bound(all(sum(a<=t<=b for a,b in intervals)==1 for t in times))
        result.append(cid)
    return sorted(result)


def verify_follow(q,row):
    code=q["Code"]
    targets=q["Targets"]
    _bound(0<len(targets)<=20 and 0<sum(map(len,targets.values()))<=512)
    for key,stamps in targets.items():
        _bound(key=="journal" or re.fullmatch("(?:[0-9a-f]{64}|[0-9a-f]{20})",key))
        _bound(stamps and max(stamps)//1000000<=time.time()-3600 and min(stamps)>0)
    if code=="perf":
        return _latencies(q,row)
    if code in ("db-query","db-role","timeout","sweep"):
        proof=_dbcheck(code,targets)
    elif code in ("db-owner","db-auth","db-init","db-io"):
        proof=_check_databases(code,targets)
    elif code=="stdin":
        proof=_input_results(targets)
    elif code in ("sandbox","tls","tcp","exec","fragment","exit","expires"):
        proof=_webcheck(code,targets)
    else:
        return {}
    _bound(proof)
    return {code:_finger(q,proof)}

def _lifecycle(cid,times,pattern,span=86400):
    _bound(re.fullmatch("[0-9a-f]{64}",cid))
    args=["PODMAN_ID="+cid,"--since=@"+str(min(times)//1000000-span),
          "--until=@"+str(min(int(time.time()),max(times)//1000000+span))]
    records=_rows(*args,"PODMAN_EVENT=create","PODMAN_EVENT=died","PODMAN_EVENT=remove")
    _bound([v["PODMAN_EVENT"] for v in records]==["create","died","remove"])
    _bound(all(re.fullmatch(pattern,v["PODMAN_NAME"]) for v in records))
    _bound(_at(records[0])<=min(times)<=max(times)<=_at(records[1])<=_at(records[2]))
    _bound(records[1]["PODMAN_EXIT_CODE"]==records[2]["PODMAN_EXIT_CODE"]=="0")
    return records


def _check_databases(code,targets):
    if code=="db-owner":
        return _owner(targets)
    active=_instance("tlcs-public-db470")
    checked=[]
    for cid,ts in targets.items():
        if cid==active[0]:
            sql="""select not pg_is_in_recovery() and current_setting('listen_addresses')='127.0.0.1'
                  and not exists(select 1 from pg_hba_file_rules where error is not null
                  or (auth_method='trust' and type<>'local' and coalesce(address,'') not in ('127.0.0.1','::1')))
                  and (select datcollate<>'' from pg_database where datname=current_database())"""
            checked.append(_database("tlcs-public-db470","15460",targets,
                        "checkpoint.*too frequently|could not receive data from client|FATAL:|PANIC:",sql))
        else:
            life=_lifecycle(cid,ts,r"kiki-verify-owner-[0-9a-f]{16}|tl-freeze[0-9]+-[a-f0-9]+|poorexam-[0-9]+-(role-)?synthetic|tlcs-review-[0-9]+-db")
            if code=="db-auth":
                # Disappearance or a clean exit does not establish the authentication policy.
                raise ValueError()
            if code=="db-io":
                jobs=_rows("PODMAN_ID="+cid,"PODMAN_EVENT=exec_died",
                        "--since=@"+str(_at(life[0])//1000000),"--until=@"+str(_at(life[2])//1000000+1))
                _bound(jobs and all(j["PODMAN_EXIT_CODE"]=="0" for j in jobs))
            checked.append(cid)
    return checked



def pg_schema():
    script='exec pg_dump -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-${POSTGRES_USER:-postgres}}" -p 15460 --schema-only -t public.tlcs_workspaces --no-privileges --no-comments --lock-wait-timeout=1s'
    data=command("podman","exec","-e","PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=2200","tlcs-public-db470","sh","-c",script)
    match=re.findall(r"CREATE TABLE public.tlcs_workspaces \(\n([^;]+)\n\);\s+ALTER TABLE public.tlcs_workspaces OWNER TO tlcs_public;",data)
    _bound(len(match)==1)
    return match[0]


def _owner(targets):
    old=_owner_id("tlcs930-restore")
    _bound(set(targets)=={old[0]} and old[1]=="exited" and old[2:5]==["0","none","0"])
    target=_owner_id("tlcs-public-db470")
    _bound(target[1]=="running" and old[5]==target[5])
    _psql(target[0],"15460","select tableowner='tlcs_public' from pg_tables where schemaname='public' and tablename='tlcs_workspaces'")
    schema=pg_schema().strip()
    sig=hashlib.sha256("\n".join([old[0],target[0],old[5],schema]).encode()).hexdigest()
    name="kiki-verify-owner-"+sig[:16]
    hits=[r for r in _rows("CONTAINER_NAME="+name,"--since=-24h") if r["MESSAGE"].strip()=="owner-restore-ok "+sig]
    _bound(len(hits)==1 and _at(hits[0])>max(targets[old[0]]))
    receipt=hits[0]["CONTAINER_ID_FULL"]
    lifecycle=_lifecycle(receipt,[_at(hits[0])],name,120)
    _bound(_owner_id("tlcs-public-db470")==target)
    return [sig,receipt,_at(lifecycle[-1])]


def _owner_id(name):
    return command("podman","inspect","--format",
                   "{{.Id}} {{.State.Status}} {{.State.ExitCode}} {{.HostConfig.NetworkMode}} {{len .Mounts}} {{.Image}}",name).split()
