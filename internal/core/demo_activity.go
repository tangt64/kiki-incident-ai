package core

// No object IDs, log messages, timestamps or arbitrary strings cross this boundary.
type DemoActivity struct {
	Open, Closed, Verified, Security int
	Roles                            []string
	History                          []string
}

func (s *Store) DemoActivity() DemoActivity {
	v := s.monitor.ops.Load()
	if v == nil {
		return DemoActivity{}
	}
	a := v.activity
	a.Roles = append([]string(nil), a.Roles...)
	a.History = append([]string(nil), a.History...)
	return a
}
func (s *Store) demoActivityLocked() DemoActivity {
	var d DemoActivity
	for i := len(s.state.Incidents) - 1; i >= 0; i-- {
		v := &s.state.Incidents[i]
		if v.Demo {
			continue
		}
		stage := "open"
		if v.Status == "resolved" {
			d.Closed++
			stage = "closed"
			if v.VerifiedAt != nil {
				d.Verified++
				stage = "verified"
			}
		} else {
			d.Open++
			if v.SecurityRule != nil {
				d.Security++
			}
			if len(v.RunbookRuns) > 0 {
				stage = "run"
			} else if v.Diagnosis != "" {
				stage = "analyzed"
			}
		}
		if len(d.History) < 8 {
			d.History = append(d.History, stage)
		}
	}
	for i := len(s.state.AgentMessages) - 1; i >= 0 && len(d.Roles) < 8; i-- {
		switch role := s.state.AgentMessages[i].Role; role {
		case "observer", "investigator", "reviewer", "executor", "verifier", "daybreak", "autopilot", "analyst", "proposer", "auditor":
			d.Roles = append(d.Roles, role)
		}
	}
	return d
}
