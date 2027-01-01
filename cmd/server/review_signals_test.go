package main

import (
	"kiki-incident-ai/internal/core"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestScopedReviewProof(t *testing.T) {
	at := time.Now().Add(-40 * 24 * time.Hour)
	sample := func(unit, message string) core.Incident {
		return core.Incident{Host: "h", NodeID: "n", Key: "h|" + unit, Unit: unit, LastSeen: at, Evidence: []core.Evidence{{Source: "loki:h", Severity: "error", Time: at, Message: message}}}
	}
	ssh := sample("sshd.service", "Failed password for root from 192.0.2.9 port 4321 ssh2")
	reset := sample("session.scope", "Read error from remote host 192.0.2.9 port 1234: Connection reset by peer")
	loki := sample("podman-restart.service", `ts=2026-12-20T18:01:48.137831Z caller=spanlogger.go:152 middleware=QueryShard.astMapperware org_id=fake user=fake level=warn msg="failed mapping AST" err="context canceled" query="{job=\"journal\"}"`)
	loki.Evidence[0].Process = "conmon"
	loki.Evidence[0].Source = "ssh-journal:h"
	loki.Evidence[0].Container = strings.Repeat("b", 64)
	for _, tc := range []struct {
		incident core.Incident
		kind     string
	}{{ssh, "root-denied"}, {reset, "reset"}, {loki, "loki-query"}} {
		i := tc.incident
		if q := observedTarget(i); q.Kind != tc.kind || !matchingProof(nil, i, q) {
			t.Fatalf("not recognized %s", tc.kind)
		}
		i.Environment = "validation"
		if specificObservation(i).Kind != "" {
			t.Fatal("validation")
		}
		i = tc.incident
		i.ArchivedEvidenceCount = 1
		if specificObservation(i).Kind != "" {
			t.Fatal("unexamined archive")
		}
		i = tc.incident
		i.Evidence = append(i.Evidence, core.Evidence{Message: "new error"})
		if specificObservation(i).Kind != "" {
			t.Fatal("mixed")
		}
	}
	ssh.Evidence[0].Message = "Failed password for operator from 192.0.2.9 port 4321 ssh2"
	if specificObservation(ssh).Kind != "" {
		t.Fatal("wrong account")
	}
	ssh.Evidence[0].Message = "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.9  user=root"
	extra := sample("", "password check failed for user (root)")
	extra.Key = "h|loki:h"
	extra.Evidence[0].Time = at.Add(-time.Millisecond)
	if !pairedDenials(extra, ssh) {
		t.Fatal("pair")
	}
	extra.Evidence[0].Time = at.Add(-time.Second)
	if pairedDenials(extra, ssh) {
		t.Fatal("time")
	}
	extra.Evidence[0].Time = at
	extra.NodeID = "new"
	if pairedDenials(extra, ssh) {
		t.Fatal("new registration")
	}
	extra.NodeID = "n"
	extra.Evidence = append(extra.Evidence, extra.Evidence[0])
	if pairedDenials(extra, ssh) {
		t.Fatal("one-to-many")
	}
}
func TestScopedResults(t *testing.T) {
	for _, tc := range []struct {
		kind, a, b string
		ok         bool
	}{
		{"loki-query", "boot:1", "boot:2", true}, {"loki-query", "boot:2", "boot:2", false}, {"loki-query", "boot:2", "other:3", false},
		{"root-denied", "boot:denied", "boot:denied", true}, {"root-denied", "boot:unknown", "boot:unknown", false},
		{"timer", "boot:retired", "boot:retired", true}, {"timer", "boot:retired", "", false},
		{"reset", "boot:session-1.scope", "boot:session-2.scope", false}, {"reset", "boot:session-1.scope", "boot:session-1.scope", true},
	} {
		if (checkedObservation(observedQuery{Kind: tc.kind}, tc.a, tc.b) != "") != tc.ok {
			t.Fatal(tc)
		}
	}
	i := core.Incident{Unit: "user@123.service", Evidence: []core.Evidence{{Message: "status: 200,", Severity: "error", Source: "ssh-journal:h"}}, LastSeen: time.Now().Add(-time.Hour), ArchivedEvidenceCount: 1}
	if proofCovers(i) {
		t.Fatal("archive missing")
	}
}

func TestReviewProbeDefensive(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 필요")
	}
	cmd := exec.Command(py, "-I", "-")
	cmd.Stdin = strings.NewReader("__name__='probe'\n" + reviewProbe + "\n" + targetProbe + "\n" + `
cid = 'a'*64
child=cid+'-000000000000abcd.service'
known='b'*64
timers=known+'-000000000000abcd.timer loaded active waiting /usr/bin/podman healthcheck run'
def user(*a):
    if a[0]=='podman': return ''
    return 'LoadState=not-found\nActiveState=inactive\n'
ts=time.time()-90000
def gone(fn=user,st=ts,inventory={},tim=timers):
    return timer_retired(fn,child,cid,st,{'ok':{'ActiveState':'active'}},inventory,{'other':known},tim)
assert gone() and not gone(st=time.time()) and not gone(tim='') and not gone(inventory={cid:'up'})
assert not gone(fn=lambda *args:None)
assert not gone(fn=lambda *args:'')
original_read=read
def sample(i,ms=90):
    return json.dumps({'__REALTIME_TIMESTAMP':int(time.time()*1e6)-1000000,'MESSAGE':json.dumps({'method':'GET','path':'/ok','requestId':str(i),'ms':ms,'status':200})})
key=hashlib.sha256(b'GET /ok').hexdigest()
read=lambda *args:chr(10).join(sample(i) for i in range(3))
assert route_samples(cid,ts,[key])
assert not route_samples(cid,ts,[key,'other'])
read=lambda *args:chr(10).join([sample(1),sample(2),sample(3,1500)])
assert not route_samples(cid,ts,[key])
now=int(time.time())
app='terminal-lab-app-blue'
events=[(now-1900,app,cid,'remove'),(now-1800,app,known,'create'),(now-1700,app,known,'start')]
assert audited_replacement(events,cid,now-2000,{app:known},now)==(app,known)
assert not audited_replacement(events[1:],cid,now-2000,{app:known},now)
assert not audited_replacement(events,cid,now-1800,{app:known},now)
assert not audited_replacement(events,cid,now-2000,{},now)
def log(i,status=200):
    return json.dumps({'MESSAGE':str(i)+' portal_app/portal1 0/0/1/3/5 '+str(status)+' 50 "GET /ok HTTP/1.1"','__REALTIME_TIMESTAMP':(now-1)*1000000})
logs=[log(1),log(2),log(3)]
assert proxy_metrics(logs,[key],now)
assert not proxy_metrics(logs+[log(4,503)],[key],now)
assert not proxy_metrics(logs[:2],[key],now)
assert not proxy_metrics(logs+[log(4).replace('/5 ','/1000 ')],[key],now)
assert not proxy_metrics(logs,[key,'other'],now)
read=original_read
def trace(event, delta, token=cid):
    return {'_COMM':'podman','PODMAN_ID':token,'PODMAN_EVENT':event,'_SYSTEMD_USER_UNIT':'observer.service','__REALTIME_TIMESTAMP':1000000+delta}
raw=[trace('create',-10000),{'_TRANSPORT':'kernel','MESSAGE':'test','__REALTIME_TIMESTAMP':1000000},trace('init',1100)]
digest=hashlib.sha256(b'test').hexdigest()
def origin():return mount_origin('\n'.join(map(json.dumps,raw)),digest)
assert origin()=='observer.service'
raw[2]['PODMAN_ID']=known
assert not origin()
now=time.time()
def log(msg,dt):return json.dumps({'_COMM':'sshd-session','MESSAGE':msg,'__REALTIME_TIMESTAMP':str(int((now-dt)*1e6))})
accepted=log('Accepted publickey for app from 192.0.2.4 port 2222',0)
lines=log('login start',1700)+'\n'+accepted
def read(*args):
    if args[0]=='systemctl':return 'active\n'
    if args[0]=='sshd':return 'permitrootlogin yes\n'
    return lines
assert ssh_window()=={'192.0.2.4'}
assert not ssh_proof({'Kind':'root-denied','Peers':['192.0.2.4']},ssh_window(),['session-1.scope'])
lines+='\n'+log('Accepted password for root from 192.0.2.4 port 23',0)
assert not ssh_window()
lines=accepted
assert not ssh_window()
from unittest.mock import patch
import urllib.parse
for dt in (1,59,119,360,3599):
    with patch("time.time_ns",return_value=(7200+dt)*10**9):
        query=urllib.parse.parse_qs(urllib.parse.urlsplit(latest_journal_path()).query)
        assert int(query["start"][0])==max(7200,7200+dt-120)*10**9
q={"Micros":1234,"Digest":hashlib.sha256(b"cancelled").hexdigest()}
def split_record(text,ts):
    return json.dumps({"MESSAGE":text,"__REALTIME_TIMESTAMP":ts})
line="caller=metrics.go:111 query="+json.dumps('{job="journal"}')+" query_type=limited length=2m0s limit=1 splits=1 status=200 returned_lines=1"
evidence=split_record("cancelled",1234)+"\n"+split_record(line,1278)
assert completed_split(evidence,q)
assert not completed_split(evidence.replace("status=200","status=500"),q)
assert not completed_split(evidence+"\n"+split_record(line,1500),q)
assert not completed_split(evidence.replace("1278","2000000"),q)
`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
}

func TestServiceProofRejectsMixedEvidence(t *testing.T) {
	at := time.Now().Add(-time.Hour)
	for _, tc := range []struct{ unit, proc, msg, cid, kind, a, b string }{
		{"sshd.service", "sshd-session", "error: send_error: write: Connection reset by peer", "", "ssh-write-reset", "quiet", "quiet"},
		{"kiki-keycloak-octavia-apply.service", "systemd", "kiki-keycloak-octavia-apply.service: start operation timed out. Terminating.", "", "timer-recovered", "completed", "completed"},
		{"podman-restart.service", "conmon", `level=error ts=2026-12-21T09:02:11.838810017Z caller=ratestore.go:301 msg="unable to get stream rates from ingester" ingester=192.0.2.1:9095 err="rpc error: code = DeadlineExceeded desc = context deadline exceeded"`, strings.Repeat("a", 64), "loki-rates", "11", "12"},
	} {
		e := core.Evidence{Time: at, Source: "ssh-journal:lab", EventID: "x", Process: tc.proc, Container: tc.cid, Message: tc.msg, Severity: "error"}
		i := core.Incident{Host: "n", Unit: tc.unit, Key: "n|" + tc.unit, LastSeen: at, Evidence: []core.Evidence{e}}
		q := specificObservation(i)
		if q.Kind != tc.kind || checkedObservation(q, "boot:"+tc.a, "boot:"+tc.b) == "" || checkedObservation(q, "boot:"+tc.a, "different:"+tc.b) != "" || checkedObservation(q, "boot:"+tc.a, "") != "" {
			t.Fatal(tc.kind, q)
		}
		if tc.kind == "loki-rates" && checkedObservation(q, "boot:12", "boot:12") != "" {
			t.Fatal("stalled stream")
		}
		i.ArchivedEvidenceCount = 1
		if specificObservation(i).Kind != "" {
			t.Fatal("archive ignored")
		}
		i.ArchivedEvidenceCount = 0
		e.Message = "different failure"
		i.Evidence = append(i.Evidence, e)
		if specificObservation(i).Kind != "" {
			t.Fatal("mixed incident")
		}
	}
}

func TestScheduledDiscussionRebasesOnlySameTarget(t *testing.T) {
	c, _, _ := autonomyFixture(t, "autonomous")
	v := core.NodeInspection{Host: "node", Trigger: "scheduled", Status: "critical", At: time.Now().Add(-time.Minute)}
	v.BindAnalysisTarget("127.0.0.1")
	first, err := c.store.SaveInspection(v)
	if err != nil {
		t.Fatal(err)
	}
	input := []core.NodeInspection{first}
	v.At = time.Now().Add(-time.Second)
	next, err := c.store.SaveInspection(v)
	if err != nil {
		t.Fatal(err)
	}
	if c.discussionSamples(input)[0].ID != next.ID || input[0].ID != first.ID {
		t.Fatal("advisory sample refresh")
	}
	v.BindAnalysisTarget("127.0.0.2")
	v.At = time.Now()
	if _, err := c.store.SaveInspection(v); err != nil {
		t.Fatal(err)
	}
	if c.discussionSamples(input)[0].ID != first.ID {
		t.Fatal("address changed")
	}
}
