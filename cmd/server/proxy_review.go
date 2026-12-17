package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"os"
	"regexp"
	"strings"
	"time"
)

var proxyStopped = regexp.MustCompile(`^\[WARNING\]\s+\([0-9]+\) : Proxy ([A-Za-z0-9_.-]+) stopped \(cumulated conns: FE: [0-9]+, BE: [0-9]+\)\.$`)
var proxyTransition = regexp.MustCompile(`^\[WARNING\]\s+\([0-9]+\) : Server ([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+) (is UP/READY \(leaving forced maintenance\)\.|is going DOWN for maintenance\. [1-9][0-9]* active and [0-9]+ backup servers left\. 0 sessions active, 0 requeued, 0 remaining in queue\.|enters drain state\. [1-9][0-9]* active and [0-9]+ backup servers online\. 0 sessions requeued, 0 total in queue\.)$`)

func proxyKey(e core.Evidence) string {
	if e.Process != "conmon" || len(e.Container) != 64 || e.Severity != "error" || !strings.HasPrefix(e.Source, "ssh-journal:") {
		return ""
	}
	m := strings.TrimSpace(e.Message)
	if v := proxyStopped.FindStringSubmatch(m); v != nil {
		return v[1] + "/BACKEND"
	}
	if v := proxyTransition.FindStringSubmatch(m); v != nil {
		return v[1] + "/" + v[2]
	}
	return ""
}

type proxyState struct {
	ID string
	Up map[string]bool
}

func proxyCovers(i core.Incident, r []proxyState) bool {
	if len(r) != 2 || r[0].ID == r[1].ID {
		return false
	}
	for _, s := range r {
		if len(s.ID) != 64 || !s.Up["portal_app/portal1"] || !s.Up["portal_app/portal2"] || !s.Up["portal_web/web"] {
			return false
		}
	}
	for _, e := range i.Evidence {
		if k := proxyKey(e); k != "" && ((r[0].ID != e.Container && r[1].ID != e.Container) || !r[0].Up[k] || !r[1].Up[k]) {
			return false
		}
	}
	return true
}

const proxyRead = `import json,subprocess as sp
out=[]
for suffix in ('a','b'):
 name='terminal-lab-proxy-'+suffix
 cid=sp.check_output(['podman','inspect','--format','{{.Id}}',name],text=True,timeout=3).strip()
 data=sp.check_output(['podman','exec','-i',cid,'socat','-','UNIX-CONNECT:/tmp/haproxy-runtime.sock'],input='show stat\n',text=True,timeout=3)
 up={}
 for row in data.splitlines():
  fields=row.split(',')
  if len(fields)>17 and fields[17]=='UP':
   up[fields[0]+'/'+fields[1]]=True
 out.append(dict(ID=cid,Up=up))
print(json.dumps(out))`

func (c *conversationCoordinator) proxyProof(ctx context.Context, n core.NodeStatus, i core.Incident) bool {
	if n.Host == "" || os.Getenv("INCIDENT_TERMINAL_LAB_HOST") != n.Host || i.Host != n.Host {
		return false
	}
	addr, cred, err := liveDemoTarget(c.store, c.runbooks.credentials, n.Host)
	if err != nil || addr == "" || addr != n.Address {
		return false
	}
	sub, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	cmd := obsSSHCommand(sub, observabilityBundle{Address: addr, credential: cred}, "python3", "-IB", "-c", "'import base64;exec(base64.b64decode(\""+base64.StdEncoding.EncodeToString([]byte(proxyRead))+"\"))'")
	data, err := cmd.Output()
	var state []proxyState
	return err == nil && len(data) < 262144 && json.Unmarshal(data, &state) == nil && proxyCovers(i, state)
}
func hasProxy(i core.Incident) bool {
	if !userUnit.MatchString(i.Unit) {
		return false
	}
	for _, e := range i.Evidence {
		if proxyKey(e) != "" {
			return true
		}
	}
	return false
}
