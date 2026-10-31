package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
)

func contextHostMention(question, host string) bool {
	if host == "" {
		return false
	}
	return regexp.MustCompile(`(?i)(^|[^a-z0-9_-])` + regexp.QuoteMeta(host) + `($|[^a-z0-9_-])`).MatchString(question)
}

func askContext(s *core.Store, question string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "조회 시각: %s\n", time.Now().UTC().Format(time.RFC3339))
	nodes := s.Nodes()
	fmt.Fprintf(&b, "등록·관측 노드 %d개:\n", len(nodes))
	demoOpen := []string{}
	realOpen := []string{}
	for _, node := range nodes {
		if node.ActiveIncidents == 0 {
			continue
		}
		if strings.HasPrefix(node.Host, "demo-") {
			demoOpen = append(demoOpen, node.Host)
		} else {
			realOpen = append(realOpen, node.Host)
		}
	}
	fmt.Fprintf(&b, "정확한 미해결 장애 집계(업무 기록이며 현재 장애 서버 수를 의미하지 않음): 모의 노드 %d개=%s; 실제·비모의 노드 %d개=%s. 아래 Incident와 점검 목록은 일부만 발췌했으므로 그 목록으로 전체 건수를 세지 마세요.\n", len(demoOpen), strings.Join(demoOpen, ", "), len(realOpen), strings.Join(realOpen, ", "))
	for i, node := range nodes {
		if i >= 60 {
			fmt.Fprintln(&b, "나머지 노드는 생략됨")
			break
		}
		fmt.Fprintf(&b, "- %s 주소=%s 상태=%s 미해결=%d 최근=%s\n", node.Host, node.Address, node.Status, node.ActiveIncidents, node.LastSeen.Format(time.RFC3339))
	}
	incidents := s.ListPreviews()
	registered := map[string]core.NodeStatus{}
	for _, node := range nodes {
		registered[node.Host] = node
	}
	scopes := map[string]int{}
	for _, v := range incidents {
		scope, _ := core.IncidentScopeForNode(v, registered[v.Host], time.Now().UTC())
		scopes[scope]++
	}
	fmt.Fprintf(&b, "현재 조치=%d, 검토=%d, 과거=%d, 완료=%d. 과거 기록을 현재 장애로 해석하지 마세요. 오래된 미해결 장애는 영향 재확인이 필요합니다.\n", scopes["current"], scopes["review"], scopes["history"], scopes["done"])
	fmt.Fprintf(&b, "Incident 총 %d건 (다음은 질문 관련·현재 조치·검토 우선 최대 8건):\n", len(incidents))
	query := strings.ToLower(question)
	selected := 0
	for pass := 0; pass < 4 && selected < 8; pass++ {
		for _, v := range incidents {
			matched := contextHostMention(query, v.Host) || strings.Contains(query, strings.ToLower(v.ID))
			if len(v.Host) < 3 {
				matched = strings.Contains(query, strings.ToLower(v.ID))
			}
			scope, scopeReason := core.IncidentScopeForNode(v, registered[v.Host], time.Now().UTC())
			category := 3
			if matched {
				category = 0
			} else if scope == "current" {
				category = 1
			} else if scope == "review" {
				category = 2
			}
			if category != pass {
				continue
			}
			fmt.Fprintf(&b, "  분류=%s · %s\n", scope, scopeReason)
			fmt.Fprintf(&b, "- ID=%s 호스트=%s 유닛=%s 상태=%s 모의=%t 최근=%s 제목=%s\n", v.ID, v.Host, v.Unit, v.Status, v.Demo || strings.HasPrefix(v.Host, "demo-"), v.LastSeen.Format(time.RFC3339), truncateContext(v.Title, 120))
			for _, e := range tailEvidence(v.Evidence, 1) {
				fmt.Fprintf(&b, "  근거 %s %s: %s\n", e.EventID, e.Time.Format(time.RFC3339), truncateContext(e.Message, 140))
			}
			if v.Diagnosis != "" {
				fmt.Fprintf(&b, "  진단: %s\n", truncateContext(v.Diagnosis, 160))
			}
			if v.Status == "resolved" && len(v.Feedback) > 0 {
				f := v.Feedback[len(v.Feedback)-1]
				fmt.Fprintf(&b, "  해결 기록 (검증=%t): %s\n", f.Verified, truncateContext(f.Resolution, 180))
			}
			selected++
			if selected >= 8 {
				break
			}
		}
	}
	checks := s.Inspections("", 100)
	fmt.Fprintf(&b, "최근 노드 점검 (최대 8개 노드):\n")
	seen := map[string]bool{}
	for _, check := range checks {
		if seen[check.Host] {
			continue
		}
		seen[check.Host] = true
		if !core.IncidentMatchesNode(core.Incident{Host: check.Host, NodeID: check.NodeID}, registered[check.Host]) {
			continue
		}
		fmt.Fprintf(&b, "- ID=%s 호스트=%s 시각=%s 상태=%s AI=%t 요약=%s\n", check.ID, check.Host, check.At.Format(time.RFC3339), check.Status, check.AIUsed, truncateContext(check.Analysis, 140))
		if len(seen) >= 8 {
			break
		}
	}
	return b.String()
}

func tailEvidence(items []core.Evidence, n int) []core.Evidence {
	if len(items) > n {
		return items[len(items)-n:]
	}
	return items
}

func truncateContext(s string, limit int) string {
	r := []rune(strings.ReplaceAll(s, "\n", " "))
	if len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return string(r)
}
