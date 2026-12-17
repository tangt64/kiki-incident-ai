package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"log"
	"os"
	"strings"
	"time"
)

//go:embed resource_probe.py
var lifecycleProbe string

func (c *conversationCoordinator) scanResources(ctx context.Context, p automationConfig, nodes map[string]core.NodeStatus) {
	if !p.Enabled || p.Paused || p.Mode != "autonomous" || !p.NonSystemd || !p.policyAuthorized() {
		return
	}
	for _, host := range strings.Split(os.Getenv("INCIDENT_LIFECYCLE_HOSTS"), ",") {
		n, ok := nodes[strings.TrimSpace(host)]
		if !ok || n.Host == "" || n.NodeID == "" || p.allows(core.Incident{Host: n.Host, Unit: "resource.audit"}, time.Now()) != nil {
			continue
		}
		addr, cred, err := liveDemoTarget(c.store, c.runbooks.credentials, n.Host)
		if err != nil || addr != n.Address || addr == "" {
			continue
		}
		mode := "files"
		if os.Getenv("INCIDENT_TERMINAL_LAB_HOST") == n.Host {
			mode = "terminal"
		}
		sub, cancel := context.WithTimeout(ctx, 95*time.Second)
		cmd := obsSSHCommand(sub, observabilityBundle{Address: addr, credential: cred}, "python3", "-IB", "-c", "'import base64;exec(base64.b64decode(\""+base64.StdEncoding.EncodeToString([]byte(lifecycleProbe))+"\"))'", mode)
		out, err := cmd.Output()
		cancel()
		var results []core.ResourceOutcome
		if err != nil || len(out) > 1048576 || json.Unmarshal(out, &results) != nil || len(results) > 100 {
			log.Print("자원 수명주기 조회 실패 · 변경 보류")
			continue
		}
		for _, v := range results {
			cur := c.automation.get()
			if ctx.Err() != nil || cur.PolicyVersion != p.PolicyVersion || !cur.Enabled || !cur.NonSystemd || cur.Mode != "autonomous" || !cur.policyAuthorized() || cur.allows(core.Incident{Host: n.Host, Unit: "resource." + v.Resource.Provider}, time.Now()) != nil {
				continue
			}
			incident, changed, e := c.store.ReconcileResource(n, v)
			if e != nil {
				log.Print("자원 근거 불일치 · 종결 보류")
				continue
			}
			if changed && incident.Status == "resolved" {
				log.Printf("resource lifecycle verified: %s", incident.ID)
				s := c.sweep
				s.mu.Lock()
				s.state.Total++
				s.state.Groups++
				s.mu.Unlock()
				s.record(recoveryReview{ID: incident.ID, Owner: incident.ID, Stage: "closed", Reason: incident.Diagnosis})
				c.sayWithSource("lifecycle-"+incident.ID, "auditor", n.Host, incident.ID, incident.Diagnosis, "verification", "")
			}
		}
	}
}
