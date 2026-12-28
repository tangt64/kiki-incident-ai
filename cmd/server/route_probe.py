"""터미널랩의 게시판 전용 구형 앱과 현재 API 인스턴스 구분. 조회만 한다."""
import csv
import hashlib
import json
import re
import time

PORTAL_SERVERS = {("portal_board","board-primary"):4000, ("portal_app","portal1"):14000, ("portal_app","portal2"):14001}


def portal_config(text):
    sections={}
    current=None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        line=" ".join(raw.split())
        if not raw[0].isspace():
            if line in sections:
                return False
            current=sections[line]=[]
        elif current is not None:
            current.append(line)
    for name in ("frontend http_in","frontend https_in"):
        lines=sections.get(name,[])
        rules=[l for l in lines if l.startswith("use_backend ")]
        def acl(key):
            matches=[l for l in lines if l.startswith("acl "+key+" ")]
            return matches[0] if len(matches)==1 else ""
        if (not acl("host_www").startswith("acl host_www hdr(host),lower,field(1,:) -i ")
                or "www.terminal-lab.kr" not in acl("host_www").split()
                or acl("is_board_api")!="acl is_board_api path_reg ^/api/board-rooms(/|$)"
                or acl("is_portal_api")!="acl is_portal_api path_beg /api/"
                or any(l.startswith("http-request ") and l.split()[1] not in
                       ("capture","deny","redirect","set-header","set-var(txn.portal_headers)","set-var(txn.portal_csp)","set-var(txn.portal_hsts)","set-var(txn.board_sandbox)") for l in lines)):
            return False
        board=False
        for rule in rules:
            if rule=="use_backend portal_app if host_www is_portal_api":
                break
            if rule=="use_backend portal_app if is_acme_http01" and acl("is_acme_http01")=="acl is_acme_http01 path_beg /.well-known/acme-challenge/":
                continue
            if re.fullmatch("use_backend portal_board if host_(www|local|local_ip) is_board_api",rule):
                board |= "host_www" in rule
                continue
            # 별도 실습 API의 명시적인 경로 조건만 선행 가능하다.
            m=re.fullmatch(r"use_backend ki2_[a-z0-9_]+ if ki2_test_host \{ method (?:GET HEAD|POST) \} (ki2_\w+)(?: .*)?",rule)
            if not m or " or " in rule or " || " in rule:
                return False
            a=acl(m[1])
            if not (a.startswith("acl "+m[1]+" path_reg ^/api/magnum/clusters/") or
                    a.startswith("acl "+m[1]+" path -m str /api/magnum/clusters/")) or a.count("/api/")>2:
                return False
        else:
            return False
        if not board:
            return False
    for backend in ("portal_board","portal_app"):
        block=sections.get("backend "+backend,[])
        expected=sorted((n,"127.0.0.1:"+str(port)) for (b,n),port in PORTAL_SERVERS.items() if b==backend)
        if ("option httpchk GET /api/health" not in block or
            any(l.startswith(("use-server ","server-template ","http-request set-path","http-request set-uri","http-request replace-")) for l in block) or
            sorted(tuple(l.split()[1:3]) for l in block if l.startswith("server "))!=expected):
            return False
    return True


def portal_live(states,stats):
    ports={}
    for line in states.splitlines():
        f=line.split()
        if len(f)<2 or f[1] not in ("portal_board","portal_app"):
            continue
        if len(f)<19 or f[4:7]!=["127.0.0.1","2","0"] or int(f[9])<120 or (f[1],f[3]) in ports:
            return False
        ports[f[1],f[3]]=int(f[18])
    if ports!=PORTAL_SERVERS:
        return False
    found=set()
    for r in csv.DictReader(stats.removeprefix("# ").splitlines()):
        key=(r["pxname"],r["svname"])
        if key not in ports:
            continue
        if key in found or r["status"]!="UP" or r["check_status"]!="L7OK" or r["check_code"]!="200":
            return False
        found.add(key)
    return found==set(ports)


def portal_proxy(user,proxy):
    def execute(*args):
        v=user("podman","exec",proxy,*args)
        if not v:
            raise ValueError()
        return v
    def runtime(query):
        return execute("sh","-c","echo '"+query+"' | socat - UNIX-CONNECT:/tmp/haproxy-runtime.sock")
    def get_pid():
        m=re.search(r"(?m)^Pid: (\d+)$",runtime("show info"))
        return m[1] if m else ""
    pid=get_pid()
    if not pid:
        return
    argv=execute("cat","/proc/"+pid+"/cmdline").rstrip("\0").split("\0")
    if argv[:3]!=["haproxy","-db","-f"] or len(argv)!=4 or not re.fullmatch(r"/tmp/tlab-aa-\d+/haproxy[.]cfg",argv[3]):
        return
    config=execute("cat",argv[3])
    if not portal_config(config) or not portal_live(runtime("show servers state"),runtime("show stat")) or get_pid()!=pid:
        return
    return pid+":"+hashlib.sha256(config.encode()).hexdigest()


def route_proof(user,good,cid,first,last):
    now=int(time.time())
    if not 0<first<=last<=now-3600 or good.get("terminal-lab-app")!=cid:
        return
    proxies=["terminal-lab-proxy-a","terminal-lab-proxy-b"]
    names=[n for n in good if re.fullmatch(r"terminal-lab-app(?:-2)?-[a-z0-9-]+",n)]
    if not 2<=len(names)<=12:
        return
    # 운영 환경의 비밀값을 전달하지 않고 포트와 인스턴스 정보만 조회한다.
    fmt='{{.Name}} {{.Id}} {{.Pod}} {{.State.Health.Status}} {{.State.StartedAt.Unix}} {{range .Config.Env}}{{if eq (index (split . "=") 0) "PORT"}}{{.}}{{end}}{{end}}'
    raw=user("podman","inspect","--format",fmt,"terminal-lab-app",*proxies,*sorted(names))
    if not raw:
        return
    apps={}
    pods=set()
    containers=set()
    for line in raw.splitlines():
        n,identity,pod,health,started,*extra=line.split()
        if good.get(n)!=identity or n in containers or health!="healthy" or not re.fullmatch("[a-f0-9]{64}",pod):
            return
        containers.add(n)
        pods.add(pod)
        if n in proxies:
            continue
        if len(extra)!=1 or not re.fullmatch("PORT=[0-9]+",extra[0]):
            return
        port=int(extra[0][5:])
        if port in apps:
            return
        apps[port]=(identity,int(started))
    if len(pods)!=1 or containers!=set(["terminal-lab-app",*names,*proxies]) or apps[4000][0]!=cid or apps[4000][1]>first:
        return
    for port in (14000,14001):
        if apps[port][0]==cid or not last<apps[port][1]<now-120:
            return
    live=[portal_proxy(user,n) for n in proxies]
    if not all(live):
        return
    # 이전 컨테이너의 로그가 실제 남아 있고 최근 지연 또는 HTTP 오류가 없어야 한다.
    journal=read("journalctl","-q","-b","--since=-30min","--no-pager","-n","501","-o","json","--output-fields=MESSAGE","CONTAINER_ID_FULL="+cid)
    if not journal or len(journal.splitlines())>500:
        return
    for line in journal.splitlines():
        row=json.loads(line)
        if not 0<=time.time()-int(row["__REALTIME_TIMESTAMP"])/1e6<=1810 or re.search(r"slow-api|http[.](?:slow|error)|status[\"']?:\s*5\d\d",row["MESSAGE"]):
            return
    result=read("curl","-q","--max-time","2","--noproxy","*","--resolve","www.terminal-lab.kr:443:127.0.0.1",
                "-s","-o","/dev/null","-w","%{response_code} %{time_total}","https://www.terminal-lab.kr/api/service-status")
    if not result or not re.fullmatch(r"200 0[.][0-9]+",result):
        return
    return "route:"+hashlib.sha256((raw+" ".join(live)).encode()).hexdigest()
