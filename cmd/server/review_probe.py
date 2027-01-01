"""target_probe.py의 읽기 전용 재검사에서만 사용한다."""


def ssh_window():
    if read("systemctl", "is-active", "sshd.service") != "active\n":
        return
    raw = read("journalctl", "-q", "--since=-30min", "-n", "5001", "-u", "sshd.service",
               "-o", "json", "--output-fields=MESSAGE,_COMM")
    data = list(rows(raw))
    if not raw or not data or len(data) > 5000 or len(data) != len(raw.splitlines()):
        return
    accepted = set()
    if not any(1500 <= time.time()-int(row["__REALTIME_TIMESTAMP"])/1e6 <= 1801 for row in data):
        return
    for row in data:
        message = row.get("MESSAGE")
        if not isinstance(message, str) or re.search(
            r"Accepted \S+ for root |Failed password|authentication failure|password check failed|Connection reset by peer|Suppressed \d+ messages",
            message, re.I
        ):
            return
        m = re.match(r"Accepted publickey for \S+ from ([0-9a-fA-F:.]+) port ", message)
        if m and row.get("_COMM") in ("sshd", "sshd-session") and 0 <= time.time()-int(row["__REALTIME_TIMESTAMP"])/1e6 <= 180:
            accepted.add(m[1])
    return accepted


def ssh_proof(q, accepted, pam):
    if not accepted or not pam:
        return
    if q["Kind"] == "root-denied":
        import ipaddress
        if not q.get("Peers") or len(q["Peers"]) > 4:
            return
        for addr in q["Peers"]:
            peer = str(ipaddress.ip_address(addr))
            cfg = read("sshd", "-T", "-C", "user=root,host="+peer+",addr="+peer)
            if not cfg or "permitrootlogin no" not in cfg.splitlines():
                return
        return "denied"
    # Loki는 session-숫자.scope를 session.scope로 정규화한다.
    # 시각과 본문 해시로 원본을 복원하고 실제 세션의 종료를 확인한다.
    t = q["At"]
    raw = read("journalctl", "-q", "--since=@"+str(t), "--until=@"+str(t+1), "-n", "301",
               "-o", "json", "--output-fields=MESSAGE,_SYSTEMD_UNIT,_COMM")
    if not raw or len(raw.splitlines()) > 300:
        return
    found = [r for r in rows(raw) if r.get("_COMM") in ("sshd", "sshd-session")
             and int(r["__REALTIME_TIMESTAMP"]) == q["Micros"] and isinstance(r.get("MESSAGE"), str)
             and hashlib.sha256(r["MESSAGE"].strip().encode()).hexdigest() == q["Digest"]]
    if len(found) != 1:
        return
    scope = found[0].get("_SYSTEMD_UNIT", "")
    peer = re.match(r"Read error from remote host (\S+) port ", found[0]["MESSAGE"].strip())
    if not peer or peer[1] not in accepted or not re.fullmatch(r"session-[0-9]+\.scope", scope) or scope in pam:
        return
    state = read("systemctl", "show", "-p", "LoadState,ActiveState", scope)
    if state and set(state.splitlines()) == {"LoadState=not-found", "ActiveState=inactive"}:
        return scope


def completed_split(raw, q):
    if not raw or len(raw.splitlines())>=100:
        return False
    hits = 0
    complete = 0
    for row in rows(raw):
        m = row["MESSAGE"]
        delta = int(row["__REALTIME_TIMESTAMP"]) - q["Micros"]
        if delta == 0 and hashlib.sha256(m.strip().encode()).hexdigest() == q["Digest"]:
            hits += 1
        if 0 <= delta <= 100000 and 'query='+json.dumps('{job="journal"}') in m and "caller=metrics.go:" in m:
            if all(k in m.split() for k in ("query_type=limited", "length=2m0s", "limit=1", "splits=1", "status=200", "returned_lines=1")):
                complete += 1
            else:
                return False
    return hits == 1 and complete == 1


def loki_proof(q):
    cid = q["Container"]
    if not CID.fullmatch(cid) or read("podman", "inspect", "--format", "{{.Id}} {{.State.Status}}", "kiki-loki") != cid+" running\n":
        return
    if q.get("Kind") == "loki-rates":
        if not healthy_ingester(cid):
            return
    else:
        recent = read("journalctl", "-q", "--since=@"+str(q["At"]), "--until=@"+str(q["At"]+2),
                      "-n", "100", "-o", "json", "--output-fields=MESSAGE", "CONTAINER_ID_FULL="+cid)
        if not completed_split(recent, q):
            return
    if not all(readiness(name) for name in ENDPOINTS):
        return
    conn = http.client.HTTPConnection("127.0.0.1", 3100, timeout=2)
    try:
        conn.request("GET", latest_journal_path())
        r = conn.getresponse()
        if r.status != 200:
            return
        data = json.loads(r.read(1048576))
        if data["status"] != "success":
            return
        latest = max(int(t) for row in data["data"]["result"] for t, _ in row["values"])
        if 0 <= time.time()-latest/1e9 < 120:
            return str(latest)
    finally:
        conn.close()


def timer_retired(user, child, cid, stamp, states, inventory, good, timers):
    if not CID.fullmatch(cid) or not re.fullmatch(cid+r"-(?:[a-f0-9]{16}|[1-9a-f][a-f0-9]{14})\.service", child) or time.time()-stamp < 86400:
        return False
    timer = child[:-8]+".timer"
    if not states or not good or not timers or cid in inventory or child in states or cid in timers:
        return False
    if any(states.get(x,{}).get("ActiveState") == "failed" for x in ("podman.service","podman.socket")):
        return False
    # 정상 작동하는 같은 사용자의 Podman 검사 체계와 대상의 폐기를 모두 대조한다.
    peers = re.findall(r"^([a-f0-9]{64})-[a-f0-9]{16}\.timer\s+loaded\s+active\s+waiting\s+.*podman healthcheck", timers, re.M)
    if not any(k in good.values() for k in peers):
        return False
    if user("podman", "ps", "-a", "--no-trunc", "--filter", "id="+cid, "--format", "{{.ID}}") != "":
        return False
    for unit in (child, timer):
        state = user("systemctl", "--user", "show", "-p", "LoadState,ActiveState", unit)
        if not state or set(state.splitlines()) != {"LoadState=not-found", "ActiveState=inactive"}:
            return False
    return True

def healthy_ingester(cid):
    # Only the original, live instance and a full quiet window count.
    raw = read("journalctl", "-q", "--since=-30min", "-n", "10001", "-o", "json",
               "--output-fields=MESSAGE", "CONTAINER_ID_FULL="+cid)
    if not raw or len(raw.splitlines()) >= 10001:
        return False
    data = list(rows(raw))
    if len(data) != len(raw.splitlines()) or not any(
            1500 <= time.time()-int(row["__REALTIME_TIMESTAMP"])/1e6 <= 1801 for row in data):
        return False
    for row in data:
        msg = row.get("MESSAGE")
        if not isinstance(msg, str) or re.search(r"unable to get stream rates|ratestore.*level=error|level=error.*ratestore|Suppressed [0-9]+ messages", msg, re.I):
            return False
    for path in ("/ring", "/scheduler/ring", "/compactor/ring"):
        conn = http.client.HTTPConnection("127.0.0.1", 3100, timeout=2)
        try:
            conn.request("GET", path)
            r = conn.getresponse()
            html = r.read(1048577)
            if r.status != 200 or len(html)>1048576 or b">ACTIVE<" not in html or b">UNHEALTHY<" in html:
                return False
        finally:
            conn.close()
    return True


def timer_recovered(unit, stamp):
    timer = unit[:-8]+".timer"
    if read("systemctl", "is-active", timer) != "active\n":
        return
    current = read("systemctl", "show", unit, "-p", "LoadState,ActiveState,Type,Result,ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp,TriggeredBy")
    if not current:
        return
    state = dict(line.split("=",1) for line in current.splitlines())
    required = {"LoadState":"loaded", "Type":"oneshot", "ActiveState":"inactive", "Result":"success", "ExecMainStatus":"0", "TriggeredBy":timer}
    if any(state.get(k)!=v for k,v in required.items()):
        return
    def utc(name):
        return datetime.datetime.strptime(state[name],"%a %Y-%m-%d %H:%M:%S UTC").replace(tzinfo=datetime.timezone.utc).timestamp()
    start = utc("ExecMainStartTimestamp")
    end = utc("ExecMainExitTimestamp")
    if not stamp < start <= end <= time.time() or time.time()-end > 180:
        return
    raw = read("journalctl", "-q", "-u", unit, "--since=-30min", "-n", "1001", "-o", "cat")
    if (raw and len(raw.splitlines()) < 1001 and not re.search(r"failed|timeout|timed out|suppressed|error",raw,re.I)
            and raw.splitlines().count("Finished Synchronize Octavia HA sources to the Keycloak backend.") >= 2):
        return "completed"
