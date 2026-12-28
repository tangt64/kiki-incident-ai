package core

import (
	"sort"
	"strings"
	"time"
)

// 이 경로만 게시판 API와 분리된 구형 인스턴스의 라우팅 전환 증명을 받는다.
// 원인별 성능 판정이나 HTTP 오류의 종결에는 사용하지 않는다.
func HistoricalRoute(i Incident, address string) bool {
	p := strings.Split(i.Key, "|")
	if i.Host != "www.terminal-lab.kr" || address == "" || len(p) != 4 || p[0] != i.Host || !userManager.MatchString(p[1]) || !containerUID.MatchString(p[2]) || !IsLatency(i) || i.Environment != "" || i.Demo || i.ArchivedEvidenceCount != 0 || len(i.EvidenceArchives)+len(i.ClusterEvidence) > 0 || len(i.Evidence) == 0 || len(i.Evidence) > 2400 || len(i.Evidence)%len(slowFields) != 0 {
		return false
	}
	rows := append([]Evidence(nil), i.Evidence...)
	sort.SliceStable(rows, func(a, b int) bool { return rows[a].Time.Before(rows[b].Time) })
	if !rows[len(rows)-1].Time.Equal(i.LastSeen) || !rows[0].Time.Equal(i.FirstSeen) {
		return false
	}
	seen := map[string]bool{}
	for j, e := range rows {
		f := j % len(slowFields)
		m := strings.TrimSpace(e.Message)
		if e.EventID == "" || seen[e.EventID] || e.Time.IsZero() || e.Time.Sub(rows[j-f].Time) > time.Second || e.Process != "conmon" || e.Severity != "warning" || e.Container != p[2] || e.Source != "ssh-journal:"+address || e.SessionUnit != "" || !slowFields[f].MatchString(m) {
			return false
		}
		seen[e.EventID] = true
		switch f {
		case 1:
			if seen[m] {
				return false
			}
			seen[m] = true
		case 2:
			if m != "instance: 1," {
				return false
			}
		case 3:
			if m != "role: 'primary'," {
				return false
			}
		case 4:
			if m != "method: 'GET'," {
				return false
			}
		case 5:
			path, _, _ := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(m, "path: '"), "',"), "?")
			switch path {
			case "/api/service-status", "/api/quota-status", "/api/self-service-vms/preflight", "/api/cloud-console/actions", "/api/cloud-console/initialization/automatic", "/api/cloud-console/snapshot":
			default:
				return false
			}
		case 6:
			if m != "status: 200," {
				return false
			}
		case 7:
			if m == "ms: 0," {
				return false
			}
		case 8:
			if !strings.Contains(m, "initialized: true,") || !strings.HasSuffix(m, "waiting: 0 }") {
				return false
			}
		}
	}
	return true
}
