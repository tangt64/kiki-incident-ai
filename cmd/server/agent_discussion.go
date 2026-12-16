package main

import (
	"context"
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"strings"
	"time"
)

const discussionPromptVersion = "v5-async"

func (c *conversationCoordinator) discuss(ctx context.Context, round string, inspections []core.NodeInspection, incident core.Incident, plan remediationPlan, auditErr error) bool {
	var interval time.Duration
	if len(inspections) > 0 && inspections[0].Trigger == "scheduled" {
		interval = c.discussionInterval
		if interval <= 0 {
			interval = 5 * time.Minute
		}
		// Unrelated healthy nodes must not invalidate or retrigger a discussion.
		relevant := make([]core.NodeInspection, 0, len(inspections))
		for _, v := range inspections {
			if incident.Host != "" && v.Host == incident.Host || incident.Host == "" && (v.Status == "warning" || v.Status == "critical") {
				relevant = append(relevant, v)
			}
		}
		if len(relevant) == 0 {
			return false
		}
		inspections = relevant
	}
	return c.queueDiscussion(ctx, round, inspections, incident, plan, auditErr, interval)
}

func discussionPrompt(role string) string {
	common := "당신은 KIKI Incident AI의 운영 토론에 참여합니다. 제공된 근거만 사용해 한국어 2~3문장으로 답하세요. 동의와 반대는 실제 근거에 따라 선택하고, 차이가 없으면 억지로 반대하지 마세요. 관측 사실과 가설을 구분하세요. 노드의 미해결 Incident 건수를 특정 서비스가 모두 유발했다고 추론하지 마세요. 앞선 발언자를 정확히 지칭하고 자신을 다른 에이전트로 지칭하지 마세요. 실행·승인을 했다고 주장하지 마세요."
	switch role {
	case "observer":
		return common + " 검사 에이전트로서 현재 상태와 가장 중요한 근거를 독립적으로 평가하고, 불확실한 점을 하나 제시하세요."
	case "proposer":
		return common + " 조치 에이전트로서 검사 의견의 어떤 부분에 동의하거나 반대하는지 근거를 들어 말하세요. 복구안을 제안하되, 재시작으로 해결되지 않을 수 있는 원인도 검토하세요."
	default:
		return common + " 당신은 감사 에이전트입니다. 검사와 조치 에이전트가 실제로 다르게 판단한 부분을 짚고 어느 쪽에 동의하는지 근거를 들어 결론 내리세요. 의견 차이가 없다면 그렇게 말하세요. 자동 실행 가능 여부나 승인 상태는 판단하거나 언급하지 마세요. 시스템이 별도로 표시합니다."
	}
}

func discussionEvidence(inspections []core.NodeInspection, incident core.Incident, plan remediationPlan) string {
	type nodeFact struct {
		Host     string `json:"host"`
		Status   string `json:"status"`
		Summary  string `json:"summary,omitempty"`
		Analysis string `json:"analysis,omitempty"`
	}
	facts := struct {
		Nodes          []nodeFact `json:"nodes"`
		IncidentID     string     `json:"incident_id,omitempty"`
		Host           string     `json:"host,omitempty"`
		Unit           string     `json:"unit,omitempty"`
		Status         string     `json:"incident_status,omitempty"`
		Evidence       []string   `json:"incident_evidence,omitempty"`
		ProposedAction string     `json:"proposed_action,omitempty"`
	}{IncidentID: incident.ID, Host: incident.Host, Unit: incident.Unit, Status: incident.Status, ProposedAction: plan.RepairReason}
	for _, item := range inspections {
		if len(facts.Nodes) >= 12 {
			break
		}
		facts.Nodes = append(facts.Nodes, nodeFact{Host: item.Host, Status: item.Status, Summary: discussionShort(item.Summary, 180), Analysis: discussionShort(item.Analysis, 240)})
	}
	seen := map[string]bool{}
	for i := len(incident.Evidence) - 1; i >= 0 && len(facts.Evidence) < 6; i-- {
		message := discussionShort(incident.Evidence[i].Message, 260)
		if message != "" && !seen[message] {
			seen[message] = true
			facts.Evidence = append(facts.Evidence, message)
		}
	}
	b, err := json.Marshal(facts)
	if err != nil {
		return fmt.Sprintf("노드 %d대, Incident %s", len(inspections), incident.ID)
	}
	return string(b)
}

func discussionShort(value string, limit int) string {
	runes := []rune(strings.TrimSpace(value))
	if len(runes) > limit {
		return string(runes[:limit])
	}
	return string(runes)
}
