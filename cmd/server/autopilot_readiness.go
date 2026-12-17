package main

import (
	"sort"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
)

type autopilotDecision struct {
	Scope       string    `json:"scope"`
	ScopeReason string    `json:"scope_reason"`
	ReasonCode  string    `json:"reason_code"`
	ActionURL   string    `json:"action_url"`
	ActionLabel string    `json:"action_label"`
	ID          string    `json:"id"`
	Host        string    `json:"host"`
	Unit        string    `json:"unit"`
	State       string    `json:"state"`
	Reason      string    `json:"reason"`
	Next        string    `json:"next"`
	LastSeen    time.Time `json:"last_seen"`
	Priority    int       `json:"priority"`
}

func (c *conversationCoordinator) readiness(active []autopilotActivity) ([]autopilotDecision, map[string]int) {
	out := []autopilotDecision{}
	counts := map[string]int{"ready": 0, "blocked": 0, "needs_analysis": 0, "unsupported": 0, "not_needed": 0, "completed": 0, "failed": 0, "running": 0}
	inspections := []core.NodeInspection{}
	registered := map[string]core.NodeStatus{}
	for _, node := range c.store.Nodes() {
		registered[node.Host] = node
		inspections = append(inspections, c.store.Inspections(node.Host, 1)...)
	}
	running := map[string]autopilotActivity{}
	for _, a := range active {
		running[a.IncidentID] = a
	}
	for _, i := range c.store.List() {
		if i.Status == "resolved" {
			continue
		}
		v := autopilotDecision{ID: i.ID, Host: i.Host, Unit: i.Unit, LastSeen: i.LastSeen, State: "blocked", Priority: repairSeverity(i), Next: "장애 상세와 실행 정책을 확인하세요."}
		v.Scope, v.ScopeReason = core.IncidentScopeForNode(i, registered[i.Host], time.Now().UTC())
		switch {
		case running[i.ID].IncidentID != "":
			v.State = "running"
			v.Reason = running[i.ID].Stage
			v.Next = "실행 에이전트의 점검·실행 결과를 기다립니다."
		case core.UserChild(i) != "":
			v.State = "blocked"
			v.Reason = restartBarrier(i)
			v.Next = "하위 사용자 유닛의 journal과 재발 여부 확인"
		case i.Demo || strings.HasPrefix(i.Host, "demo-"):
			v.State = "unsupported"
			v.Reason = "모의 장애는 실제 서버 자동 실행 대상에서 제외됩니다."
			v.Next = "실제 시험 장애 또는 실제 서비스 장애를 사용하세요."
		case i.ResponseDecision != nil && i.ResponseDecision.Need == "unnecessary":
			v.State = "not_needed"
			v.Reason = i.ResponseDecision.Reason
			v.Next = "노드 상태를 관찰합니다. 상태가 바뀌면 재분석하세요."
		case i.Key == i.Host+"|monitoring" && i.ResponseDecision != nil && (i.ResponseDecision.Source == "ssh-procfs" || i.ResponseDecision.Source == "metrics") && !managedDuplicateIncident(i):
			v.State = "blocked"
			v.Reason = "자원 이상 관측 완료 · 추가 원인 조사와 담당자 검토가 필요합니다. 자원 장애에는 일괄 재시작 복구를 적용하지 않습니다."
			v.Next = i.ResponseDecision.NextAction
		case !inspectUnitPattern.MatchString(i.Unit) && containerID(i.Unit) == "" && i.Key != i.Host+"|monitoring":
			v.State = "unsupported"
			v.Reason = "일반 서비스 복구 대상이 아닌 과거 세션·기타 로그입니다. 자동 분석 예정으로 표시하지 않습니다."
			v.Next = "현재 영향과 로그 원인을 확인한 후 수동 처리하세요. 대상이 사라졌다는 이유만으로 해결 처리하지 않습니다."
		case containerID(i.Unit) != "" && !c.runbooks.extendedEnabled():
			v.State = "unsupported"
			v.Reason = "컨테이너 재검증에는 설정의 확장 장애 검사가 필요합니다. 현재 설정에서는 자동 분석 예정으로 표시하지 않습니다."
			v.Next = "확장 장애 검사 허용 여부를 확인하세요."
		case restartBarrier(i) != "":
			v.Reason = restartBarrier(i)
			v.Next = "원인 조치 후 재검증 · 재시작 금지"
		case i.Status != "analyzed" && i.Status != "approved":
			v.State = "needs_analysis"
			v.Reason = "아직 장애 분석이 완료되지 않았습니다."
			v.Next = "장애목록에서 장애 분석을 수행하세요."
			policy := c.automation.get()
			if registered[i.Host].Registered && policy.Enabled && !policy.Paused && policy.policyAuthorized() && policy.allows(i, time.Now()) == nil {
				v.Next = "다음 감시 주기에 SSH 상태 확인·자동 분석을 수행합니다."
			}
		case !inspectUnitPattern.MatchString(i.Unit) && !managedDuplicateIncident(i) && containerID(i.Unit) == "":
			v.State = "unsupported"
			v.Reason = "현재 자율 복구는 systemd 서비스 재시작을 지원합니다."
			v.Next = "확장 장애 검사를 하거나 생성 작업에서 수동 승인·실행하세요."
		default:
			attempted := false
			for _, run := range i.RunbookRuns {
				if run.Runbook == autoRepairRunbookID && run.Mode == "execute" {
					attempted = true
					v.State = "completed"
					v.Reason = "자동 실행 1회 완료 · 장애 해결 확정은 별도 확인이 필요합니다."
					v.Next = "실제 서비스 상태와 해결 결과를 확인하세요."
					for _, t := range c.store.GeneratedTaskSummaries() {
						if t.IncidentID == i.ID && t.Verification != nil && !t.Verification.Recovered {
							v.State = "failed"
							v.Reason = "명령 실행 성공 · 실제 복구 확인 실패"
							v.Next = "실행 기록과 SSH 상태 확인 후 최신 근거로 재진단하세요."
						}
					}
					if run.ExitCode != 0 {
						v.State = "failed"
						v.Reason = "자동 실행 실패 · 같은 장애의 반복 실행은 차단됩니다."
						v.Next = "실행 기록의 오류와 실제 노드 상태를 확인하세요."
					}
				}
			}
			if !attempted {
				p, e := remediationFor(i, c.runbooks)
				if e != nil {
					v.Reason = e.Error()
				} else if p.Kind != "service-restart-review" && p.Kind != "managed-duplicate-retire" && p.Kind != "container-start-review" {
					v.State = "unsupported"
					v.Reason = "자동 재시작 복구안이 없는 장애입니다."
					v.Next = "런북 미리보기와 장애 근거를 확인하세요."
				} else if e = c.audit(i, p, inspections); e != nil {
					v.Reason = e.Error()
					if strings.Contains(v.Reason, "담당자") {
						v.Next = "장애목록에서 담당자 승인을 기록하세요."
					} else if strings.Contains(v.Reason, "관리자 자동 실행 승인") {
						v.Next = "장애목록에서 생성된 복구안의 자동 실행을 관리자 계정으로 승인하세요."
					} else if strings.Contains(v.Reason, "근거") {
						v.Next = "노드 수집·점검 후 최신 근거로 다시 분석하세요."
					}
				} else {
					v.State = "ready"
					v.Reason = "정책·최신 근거·노드·담당자 및 복구안 승인을 통과했습니다."
					v.Next = "다음 감시 주기에 사전 점검 후 실행합니다."
					if c.automation.get().prioritize() {
						v.Next = "장애 복구 우선 · 심각도 순으로 사전 점검·복구·검증합니다. 추가 LLM 토론은 실행을 지연시키지 않습니다."
					}
				}
			}
		}
		v.ReasonCode = "incident_review"
		if v.State == "ready" {
			if err := c.runbooks.storage.guard(); err != nil {
				v.State = "blocked"
				v.Reason = err.Error()
				v.Next = "설정의 저장 공간·보관 정책에서 공간 확보 후 상태를 다시 확인하세요."
			}
		}
		v.ActionURL = "#incidents"
		v.ActionLabel = "장애 상세 확인"
		switch {
		case strings.Contains(v.Reason, "저장 공간") || strings.Contains(v.Reason, "디스크 여유"):
			v.ReasonCode = "storage_pressure"
			v.ActionURL = "#settings"
			v.ActionLabel = "저장 공간 정책 확인"
		case strings.Contains(v.Reason, "SSH") || strings.Contains(v.Reason, "접속") || strings.Contains(v.Reason, "sudo"):
			v.ReasonCode = "node_access"
			v.ActionURL = "#nodes"
			v.ActionLabel = "노드 접속 설정 확인"
		case strings.Contains(v.Reason, "근거"):
			v.ReasonCode = "evidence_refresh"
			v.ActionURL = "#agent"
			v.ActionLabel = "최신 수집 상태 확인"
		case strings.Contains(v.Reason, "승인") || strings.Contains(v.Reason, "담당자"):
			v.ReasonCode = "approval_required"
			v.ActionLabel = "복구안 승인 확인"
		case strings.Contains(v.Reason, "정책") || strings.Contains(v.Reason, "설정"):
			v.ReasonCode = "policy_review"
			v.ActionURL = "#settings"
			v.ActionLabel = "실행 정책 확인"
		case v.State == "failed" || v.State == "completed":
			v.ReasonCode = "execution_review"
			v.ActionURL = "#tasks"
			v.ActionLabel = "실행·검증 기록 확인"
		case v.State == "unsupported":
			v.ReasonCode = "unsupported_target"
		}
		if c.sweep != nil && proofGoal(i) != "" && (v.State == "unsupported" && v.Reason == "자동 재시작 복구안이 없는 장애입니다." || dumpUnit.MatchString(i.Unit) && v.Reason == restartBarrier(i)) {
			snap := c.sweep.snapshot()
			if row, ok := snap.Rows[i.ID]; ok && strings.Contains(row.Reason, "자동 기능 재검증") && time.Since(snap.Started) < 3*time.Minute && !snap.Started.Before(i.LastSeen) {
				v.State = "needs_analysis"
				v.ReasonCode = "functional_review"
				v.Reason = row.Reason
				v.Next = "다음 주기에 기능을 자동 재확인합니다. 재시작은 수행하지 않습니다."
			}
		}
		counts[v.State]++
		out = append(out, v)
	}
	if c.automation.get().prioritize() {
		sort.SliceStable(out, func(a, b int) bool {
			if (out[a].State == "ready") != (out[b].State == "ready") {
				return out[a].State == "ready"
			}
			return out[a].Priority > out[b].Priority
		})
	}
	return out, counts
}
