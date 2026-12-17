package core

import (
	"strings"
	"time"
)

// IncidentScope classifies work without claiming recovery or changing history.
func IncidentScope(v Incident, registered bool, now time.Time) (string, string) {
	if v.Status == "resolved" {
		return "done", "해결 완료 기록"
	}
	if v.ClusterProvider != "" {
		return "review", "클러스터 API의 읽기 전용 진단 근거"
	}
	if !registered {
		return "history", "현재 관리 대상이 아닌 노드의 기록"
	}
	if v.Demo || strings.HasPrefix(v.Host, "demo-") {
		return "history", "모의 장애 기록"
	}
	if v.AgentReview != nil && v.AgentReview.Action == "archive" && v.AgentReview.LastSeen.Equal(v.LastSeen) {
		return "history", "장기 미재발 세션 보관 · 복구 미확정"
	}
	if child := UserChild(v); child != "" {
		return "review", "사용자 하위 유닛 실패 · " + child + " · 상위 서비스 상태와 분리"
	}
	if v.ResponseDecision != nil && v.ResponseDecision.Need == "unnecessary" && !v.ResponseDecision.CheckedAt.IsZero() && now.Sub(v.ResponseDecision.CheckedAt) <= 15*time.Minute && !v.ResponseDecision.CheckedAt.Before(v.LastSeen) {
		return "review", "현재 복구 불필요 · 정상 확인 및 종결 검토"
	}
	if !observedService.MatchString(v.Unit) && !strings.HasPrefix(v.Unit, "libpod-") && v.Key != v.Host+"|monitoring" {
		return "review", "로그 영향 확인 및 종결 검토"
	}
	if v.LastSeen.IsZero() || now.Sub(v.LastSeen) > 15*time.Minute || v.LastSeen.After(now.Add(time.Minute)) {
		return "current", "미해결 장애 유지 · 수집 지연 또는 시각 이상으로 현재 영향 재확인 필요"
	}
	return "current", "등록 노드의 최근 근거 · 현재 조치 필요성 확인"
}

func IncidentScopeForNode(v Incident, node NodeStatus, now time.Time) (string, string) {
	if v.Status != "resolved" && node.Registered && !IncidentMatchesNode(v, node) {
		return "history", "이전 노드 등록 세대의 기록"
	}
	return IncidentScope(v, node.Registered, now)
}
