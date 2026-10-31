package main

import (
	"kiki-incident-ai/internal/core"
	"time"
)

// The percentage describes fresh node inspections, never the historical backlog.
func autopilotGoal(s *core.Store, p automationConfig, active []autopilotActivity) map[string]any {
	total, known, faulty, warning := 0, 0, 0, 0
	for _, node := range s.Nodes() {
		if !node.Registered {
			continue
		}
		if len(p.Hosts) > 0 {
			found := false
			for _, h := range p.Hosts {
				if h == node.Host {
					found = true
				}
			}
			if !found {
				continue
			}
		}
		total++
		checks := s.Inspections(node.Host, 1)
		if len(checks) == 0 || time.Since(checks[0].At) > 3*time.Minute || time.Until(checks[0].At) > time.Minute {
			continue
		}
		if checks[0].Status != "normal" && checks[0].Status != "critical" && checks[0].Status != "warning" {
			continue
		}
		known++
		if checks[0].Status == "warning" {
			warning++
		}
		if checks[0].Status == "critical" {
			faulty++
		}
	}
	var rate any
	if known > 0 {
		rate = 100 * float64(faulty) / float64(known)
	}
	state := "off"
	if p.Burst && p.Enabled && !p.Paused && p.Mode != "observe" {
		state = "waiting"
		if len(active) > 0 {
			state = "running"
		} else if total > 0 && known == total && faulty == 0 {
			state = "target_reached"
		}
	}
	return map[string]any{"target_percent": 0, "fault_percent": rate, "total_nodes": total, "known_nodes": known, "unknown_nodes": total - known, "faulty_nodes": faulty, "warning_nodes": warning, "state": state, "definition": "최근 3분 점검에서 장애(critical)인 노드 / 상태가 확인된 허용 노드 · 주의는 별도 · 미확인은 분모 제외"}
}
