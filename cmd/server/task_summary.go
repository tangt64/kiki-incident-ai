package main

import (
	"kiki-incident-ai/internal/core"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

func decorateTaskView(v *taskView) {
	if v.Kind == "" {
		v.Kind = "repair"
		if !v.Executable {
			v.Kind = "inspection"
		}
	}
	v.Outcome = "ready"
	if v.Status == "failed" {
		v.Outcome = "failed"
	}
	if v.Status == "completed" {
		v.Outcome = "executed"
		if v.Kind == "inspection" {
			for _, run := range v.Runs {
				if run.Mode == "inspect" {
					v.Outcome = "inspected"
				}
			}
		}
	}
	if v.Verification != nil {
		if v.Verification.Recovered {
			v.Outcome = "recovered"
		} else {
			v.Outcome = "verification_failed"
		}
	}
	if v.Activity == "checking" || v.Activity == "executing" || v.Activity == "verifying" {
		v.Outcome = v.Activity
	}
	if v.Activity == "interrupted" {
		v.Outcome = "interrupted"
		v.BlockReason = "서버 재시작·취소·시간초과로 작업이 중단됐습니다. 노드 상태와 실행 기록을 확인하세요."
	}
}
func lastTaskMessages(items []core.AgentMessage, n int) []core.AgentMessage {
	if len(items) > n {
		return items[len(items)-n:]
	}
	return items
}
func (s *runbookService) listTaskSummaries(w http.ResponseWriter, r *http.Request) {
	items := []taskView{}
	counts := map[string]int{"pending": 0, "completed": 0, "failed": 0}
	for _, t := range s.store.GeneratedTaskSummaries() {
		v := taskView{GeneratedTask: t, Status: "pending", Runs: t.Runs}
		incident, ok := s.store.Get(t.IncidentID)
		if ok {
			v.IncidentStatus = incident.Status
			v.ApprovedBy = incident.ApprovedBy
			v.Kind = "repair"
			if !t.Executable {
				v.Kind = "inspection"
			}
			if incident.Demo {
				v.Kind = "demo"
			}
		}
		for _, run := range t.Runs {
			if run.Mode == "execute" || run.Mode == "inspect" && !t.Executable {
				v.Status = "failed"
				if run.ExitCode == 0 {
					v.Status = "completed"
				}
			}
		}
		decorateTaskView(&v)
		counts[v.Status]++
		items = append(items, v)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.After(items[j].CreatedAt) })
	filtered := []taskView{}
	query := strings.ToLower(r.URL.Query().Get("q"))
	for _, v := range items {
		if outcome := r.URL.Query().Get("outcome"); outcome != "" && v.Outcome != outcome {
			continue
		}
		if status := r.URL.Query().Get("status"); status != "" && v.Status != status {
			continue
		}
		if kind := r.URL.Query().Get("kind"); kind != "" && v.Kind != kind {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(v.Host+" "+v.Unit+" "+v.IncidentID+" "+v.Engine), query) {
			continue
		}
		filtered = append(filtered, v)
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if offset < 0 {
		offset = 0
	}
	if limit < 1 || limit > 100 {
		limit = 50
	}
	if selected := r.URL.Query().Get("selected"); selected != "" {
		for i, v := range filtered {
			if v.ID == selected {
				offset = (i / limit) * limit
				break
			}
		}
	}
	start := offset
	if start > len(filtered) {
		start = len(filtered)
	}
	end := start + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	respond(w, 200, map[string]any{"items": filtered[start:end], "total": len(filtered), "stored": len(items), "counts": counts, "offset": offset, "limit": limit})
}
