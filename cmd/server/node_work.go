package main

import (
	"kiki-incident-ai/internal/core"
	"sort"
	"strings"
	"time"
)

type nodeWorkEvent struct {
	At     time.Time `json:"at"`
	Stage  string    `json:"stage"`
	Result string    `json:"result"`
}
type nodeWork struct {
	Host       string          `json:"host"`
	Stage      string          `json:"stage"`
	Active     bool            `json:"active"`
	Role       string          `json:"role,omitempty"`
	Action     string          `json:"action,omitempty"`
	Engine     string          `json:"engine,omitempty"`
	Unit       string          `json:"unit,omitempty"`
	IncidentID string          `json:"incident_id,omitempty"`
	StartedAt  time.Time       `json:"started_at,omitempty"`
	LastResult string          `json:"last_result,omitempty"`
	LastAt     time.Time       `json:"last_at,omitempty"`
	Reason     string          `json:"reason,omitempty"`
	Next       string          `json:"next,omitempty"`
	History    []nodeWorkEvent `json:"history"`
}

func workStage(text string) string {
	switch {
	case strings.Contains(text, "검증") || strings.Contains(text, "복구 확인"):
		return "verifying"
	case strings.Contains(text, "실행"):
		return "executing"
	case strings.Contains(text, "분석"):
		return "analyzing"
	case strings.Contains(text, "승인") || strings.Contains(text, "감사"):
		return "auditing"
	default:
		return "checking"
	}
}

func (c *conversationCoordinator) nodeWork(executions []core.AgentExecution) []nodeWork {
	activities := c.activities.snapshot()
	active := c.autopilot.status()
	decisions, _ := c.readiness(active)
	incidents := c.store.List()
	result := []nodeWork{}
	for _, node := range c.store.Nodes() {
		if !node.Registered {
			continue
		}
		w := nodeWork{Host: node.Host, Stage: "idle", History: []nodeWorkEvent{}}
		// Historical failures stay historical; they do not mean an agent is running now.
		for _, i := range incidents {
			if i.Host != node.Host {
				continue
			}
			for _, run := range i.RunbookRuns {
				if run.Mode != "execute" || !run.At.After(w.LastAt) {
					continue
				}
				w.LastAt = run.At
				w.IncidentID = i.ID
				w.Unit = i.Unit
				w.LastResult = "실행 완료 · 복구 검증 대기"
				if run.ExitCode != 0 {
					w.LastResult = "실행 실패 · 원인 확인 필요"
				}
				if i.Status == "resolved" && i.VerifiedAt != nil {
					w.LastResult = "복구 검증 완료"
					w.LastAt = *i.VerifiedAt
				}
			}
		}
		var chosen *autopilotDecision
		for index := range decisions {
			d := &decisions[index]
			if d.Host != node.Host || d.State == "not_needed" || d.State == "completed" {
				continue
			}
			if chosen == nil || d.Priority > chosen.Priority || d.Priority == chosen.Priority && d.LastSeen.After(chosen.LastSeen) {
				chosen = d
			}
		}
		if chosen != nil {
			w.Stage = "blocked"
			if chosen.State == "ready" {
				w.Stage = "ready"
			}
			w.IncidentID = chosen.ID
			w.Unit = chosen.Unit
			w.Reason = chosen.Reason
			w.Next = chosen.Next
		}
		for _, e := range executions {
			if e.Host != node.Host || (e.State != "running" && e.State != "queued") {
				continue
			}
			if w.Active && w.StartedAt.After(e.StartedAt) {
				continue
			}
			w.Active = true
			w.Stage = "executing"
			if e.Mode == "check" || e.Mode == "inspect" {
				w.Stage = "checking"
			}
			if e.State == "queued" {
				w.Stage = "queued"
			}
			w.Role = "executor"
			w.Engine = e.Engine
			w.IncidentID = e.IncidentID
			w.StartedAt = e.StartedAt
			w.Reason = ""
			w.Next = ""
			w.Action = "승인된 작업 · " + e.Mode
		}
		for _, a := range active {
			if a.Host == node.Host {
				w.Active = true
				w.Stage = workStage(a.Stage)
				w.IncidentID = a.IncidentID
				w.Unit = a.Unit
				w.Role = "autopilot"
				w.StartedAt = a.StartedAt
				w.Action = a.Stage
				w.Reason = ""
				w.Next = ""
			}
		}
		if !w.Active {
			for _, a := range activities {
				if a.State != "running" {
					continue
				}
				for _, target := range a.Targets {
					if target.Host != node.Host {
						continue
					}
					w.Active = true
					w.Stage = "checking"
					if a.Mode == "analysis" {
						w.Stage = "analyzing"
					}
					if a.Role == "auditor" {
						w.Stage = "auditing"
					}
					w.Role = a.Role
					w.Action = a.Action
					w.StartedAt = a.StartedAt
				}
			}
		}
		if w.IncidentID != "" {
			if i, ok := c.store.Get(w.IncidentID); ok {
				if w.Unit == "" {
					w.Unit = i.Unit
				}
				if i.ResponseDecision != nil {
					w.History = append(w.History, nodeWorkEvent{i.ResponseDecision.CheckedAt, "analyzing", i.ResponseDecision.Reason})
				}
				if i.AutoApprovedAt != nil {
					w.History = append(w.History, nodeWorkEvent{*i.AutoApprovedAt, "auditing", "승인자: " + i.AutoApprovedBy})
				}
				for _, run := range i.RunbookRuns {
					stage := "checking"
					if run.Mode == "execute" {
						stage = "executing"
					}
					state := "성공"
					if run.ExitCode != 0 {
						state = "실패"
					}
					w.History = append(w.History, nodeWorkEvent{run.At, stage, run.Mode + " · " + state})
				}
				if i.VerifiedAt != nil {
					w.History = append(w.History, nodeWorkEvent{*i.VerifiedAt, "verifying", "복구 검증 완료"})
				}
				sort.SliceStable(w.History, func(a, b int) bool { return w.History[a].At.Before(w.History[b].At) })
				if len(w.History) > 8 {
					w.History = w.History[len(w.History)-8:]
				}
			}
		}
		trim := func(s string) string {
			r := []rune(s)
			if len(r) > 300 {
				return string(r[:300]) + "…"
			}
			return s
		}
		w.Action = trim(w.Action)
		w.Reason = trim(w.Reason)
		w.Next = trim(w.Next)
		for index := range w.History {
			w.History[index].Result = trim(w.History[index].Result)
		}
		result = append(result, w)
	}
	return result
}
