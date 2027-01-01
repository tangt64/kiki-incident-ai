package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"regexp"
	"sort"
	"strings"
	"time"
)

type observedQuery struct {
	Routes                       []string `json:",omitempty"`
	RouteSince                   int64    `json:",omitempty"`
	Kind, Unit, Child, Container string
	At                           int64
	Peers                        []string `json:",omitempty"`
	Digest                       string   `json:",omitempty"`
	Micros                       int64    `json:",omitempty"`
}

// 16진수 타이머 접미사는 맨 앞의 0이 생략될 수 있다. 컨테이너 ID는 항상 전체를 비교한다.
var timerChild = regexp.MustCompile("^([a-f0-9]{64})-([a-f0-9]{16}|[1-9a-f][a-f0-9]{14})[.]service$")
var bridgeUnit = regexp.MustCompile("^run-u[0-9]+[.]service$")
var deniedRelease = regexp.MustCompile("^A security policy denied :[0-9]+[.][0-9]+ to send method call /org/freedesktop/login1:org[.]freedesktop[.]login1[.]Manager[.]ReleaseSession to org[.]freedesktop[.]login1[.]$")
var reviewNotes = map[string]string{
	"ssh-write-reset": "단일 SSH 세션의 상대측 연결 초기화 · sshd 설정 검사, 최근 공개키 인증 및 30분 미재발 확인 · 세션 재시작 없음",
	"timer-recovered": "동기화 시간 초과 이후 동일 타이머의 후속 실행 성공·종료 코드 0 및 최근 실패 없음",
	"loki-rates":      "Loki ingester 속도 조회 시간 초과 · 동일 컨테이너의 링 정상, 최근 오류 없음 및 journal 검색 결과 전진 확인",
	"loki-query":      "동일 Loki 컨테이너의 journal 검색과 최신 로그 전진 확인 · 과거 요청 취소 기록 보존",
	"root-denied":     "과거 root 인증 거부 · 해당 출발지의 직접 로그인 금지 정책, SSH 정상 및 최근 인증 로그 확인 · 보안 이력 보존",
	"reset":           "원본 SSH 세션 종료 · 동일 출발지의 후속 공개 키 인증과 최근 연결 상태 확인",
	"retired":         "폐기된 컨테이너 전용 검사 타이머 종료 · 다른 검사 타이머 및 Podman 정상 확인 · 기존 서비스의 복구 여부 별도",
	"timer":           "컨테이너 상태 검사 정상 복귀 또는 구버전 검사 종료·대체 컨테이너 정상",
	"child":           "장애 이후 동일 사용자 유닛 정상 실행 확인",
	"dbus":            "로그인 세션 반환 거부 미재발 · 사용자 버스 정상",
	"bridge":          "실패한 임시 브리지 종료 · 사용자 버스 직접 조회 성공",
	"session":         "브리지 세션 종료 및 PAM 오류 미재발",
	"cache":           "장애 이후 DNF 캐시 갱신 성공 및 타이머 활성",
	"monitor":         "정상 전송 로그 · 모니터링 4종 응답 검증",
	"latency":         "해당 구버전 인스턴스 종료 · 대체 컨테이너 정상 (전체 API 성능 판정 제외)",
}

func observedTarget(i core.Incident) (q observedQuery) {
	if special := specificObservation(i); special.Kind != "" {
		return special
	}
	q.Unit = i.Unit
	q.At = i.LastSeen.Unix()
	switch {
	case core.IsLatency(i):
		parts := strings.Split(i.Key, "|")
		if len(parts) == 4 && fullContainer.MatchString(parts[2]) {
			q.Kind = "latency"
			q.Container = parts[2]
		}
	case core.UserChild(i) != "":
		q.Child = core.UserChild(i)
		// A zero exit on a deferred or dry-run backup is not a recovery.
		if backupChildren[q.Child] != "" || strings.HasPrefix(q.Child, "tl-v23-freeze-backup-resume-") {
			return observedQuery{}
		}
		if m := timerChild.FindStringSubmatch(q.Child); m != nil {
			q.Kind = "timer"
			q.Container = m[1]
		} else if strings.HasSuffix(q.Child, ".service") {
			q.Kind = "child"
		}
	case i.Unit == "dbus-broker.service":
		q.Kind = "dbus"
	case bridgeUnit.MatchString(i.Unit):
		q.Kind = "bridge"
	case scopeName.MatchString(i.Unit) && strings.HasPrefix(i.Unit, "session-") && len(i.Evidence) == 2 && i.ArchivedEvidenceCount == 0:
		if i.Evidence[0].Process == "systemd-stdio-b" && strings.TrimSpace(i.Evidence[0].Message) == "Failed to send message: Transport endpoint is not connected" && strings.HasPrefix(i.Evidence[0].Source, "ssh-journal:") {
			v := i
			v.Evidence = i.Evidence[1:]
			if core.IsPAMReleaseFailure(v) {
				q.Kind = "session"
			}
		}
	case i.Unit == "init.scope":
		q.Kind = "cache"
	case i.Unit == "podman-restart.service" || strings.HasPrefix(i.Unit, "libpod-conmon-"):
		q.Kind = "monitor"
	}
	return
}
func recoveryRoutes(rows []core.Evidence) []string {
	seen := map[string]bool{}
	method := ""
	paths := 0
	for _, e := range rows {
		m := strings.TrimSpace(e.Message)
		if strings.HasPrefix(m, "method: '") {
			method = strings.TrimSuffix(strings.TrimPrefix(m, "method: '"), "',")
			continue
		}
		if strings.HasPrefix(m, "path: '") {
			if method == "" || !strings.HasSuffix(m, "',") {
				return nil
			}
			path := strings.TrimSuffix(strings.TrimPrefix(m, "path: '"), "',")
			seen[fmt.Sprintf("%x", sha256.Sum256([]byte(method+" "+path)))] = true
			paths++
			if len(seen) > 24 {
				return nil
			}
		}
		method = ""
	}
	if paths*10 != len(rows) {
		return nil
	}
	var out []string
	for key := range seen {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func matchingProof(s *core.Store, i core.Incident, q observedQuery, target ...*observedQuery) bool {
	var history []core.Evidence
	total := len(i.Evidence) + i.ArchivedEvidenceCount
	if total == 0 || total > 2400 && (q.Kind != "latency" || total > 6000) || len(i.ClusterEvidence) > 0 {
		return false
	}
	switch q.Kind {
	case "loki-query", "root-denied", "reset", "ssh-write-reset", "timer-recovered", "loki-rates":
		return specificObservation(i).Kind == q.Kind
	}
	trustedChild := false
	timerSource := ""
	var lastLegacy, lastSystemd time.Time
	for offset := 0; offset < total; {
		rows, n, err := s.EvidencePage(i.ID, offset, 200)
		if err != nil || total != n || len(rows) == 0 {
			return false
		}
		for _, e := range rows {
			m := strings.TrimSpace(e.Message)
			if q.Kind != "cache" && !strings.HasPrefix(e.Source, "ssh-journal:") {
				return false
			}
			switch q.Kind {
			case "child", "timer":
				if q.Kind == "timer" {
					// 구버전 수집기는 프로세스명을 기록하지 않았다. 보관분까지
					// 같은 수집원·전체 타이머 ID로 대조하고 후속 systemd 기록을 요구한다.
					if timerSource == "" {
						timerSource = e.Source
					}
					if e.Source != timerSource || e.EventID == "" || m != q.Child+": Failed with result 'exit-code'." || e.Time.IsZero() || e.Time.After(i.LastSeen) {
						return false
					}
					if e.Process == "" && lastLegacy.Before(e.Time) {
						lastLegacy = e.Time
					}
					if e.Process == "systemd" && lastSystemd.Before(e.Time) {
						lastSystemd = e.Time
					}
				}
				if e.Process == "systemd" {
					trustedChild = true
				}
				legacy := e.Process == "" && m == q.Child+": Failed with result 'exit-code'."
				if (!legacy && e.Process != "systemd") || core.ChildFailure(i.Unit, m) != q.Child {
					return false
				}
			case "monitor":
				if !core.RoutineMonitorLog(e.Source, m, e.Severity) {
					return false
				}
			case "dbus":
				if e.Process != "dbus-broker" || !deniedRelease.MatchString(m) {
					return false
				}
			case "bridge":
				if e.Process != "systemd" || m != i.Unit+": Failed with result 'exit-code'." {
					return false
				}
			case "session":
				if total != 2 {
					return false
				}
			case "cache":
				if !strings.HasPrefix(e.Source, "loki:") || !(m == "Failed to start dnf makecache." || m == "dnf-makecache.service: Failed with result 'exit-code'." || m == "dnf-makecache.service: Main process exited, code=exited, status=1/FAILURE") {
					return false
				}
			case "latency":
				if e.Process != "conmon" || e.Container != q.Container || e.Severity != "warning" {
					return false
				}
			default:
				return false
			}
		}
		if q.Kind == "latency" {
			history = append(history, rows...)
		}
		offset += len(rows)
	}
	if len(history) == total && len(target) == 1 {
		target[0].Routes = recoveryRoutes(history)
	}
	if q.Kind == "timer" {
		return trustedChild && lastSystemd.After(lastLegacy)
	}
	return q.Kind != "child" || trustedChild
}

func (c *conversationCoordinator) reconcileObserved(ctx context.Context, p automationConfig, n core.NodeStatus, checks []core.NodeInspection, items []core.Incident, mode string) {
	if !p.Enabled || p.Paused || p.Mode != "autonomous" || !p.NonSystemd || !p.policyAuthorized() || !n.Registered || n.NodeID == "" || c.runbooks == nil || c.runbooks.credentials == nil {
		return
	}
	fresh := false
	for _, ch := range checks {
		if ch.Host == n.Host && ch.NodeID == n.NodeID && ch.Status != "unknown" && time.Since(ch.At) >= 0 && time.Since(ch.At) < 3*time.Minute {
			fresh = true
			break
		}
	}
	if !fresh {
		return
	}
	defer c.reviewCauses(ctx, p, n, items, mode)
	queries := map[string]observedQuery{}
	candidates := map[string]core.Incident{}
	var unbound []core.Incident
	for _, i := range items {
		if i.Host != n.Host || i.NodeID != n.NodeID || i.Status != "open" && i.Status != "analyzed" || i.Demo || i.Resource != nil || i.SecurityRule != nil || i.Environment == "validation" || i.ClusterProvider != "" || len(i.RunbookRuns) > 0 || i.LastSeen.IsZero() || time.Since(i.LastSeen) < 3*time.Minute || p.allows(i, time.Now()) != nil {
			continue
		}
		scope, _ := core.IncidentScopeForNode(i, n, time.Now())
		if scope == "history" || mode == "review" && scope != "review" {
			continue
		}
		q := observedTarget(i)
		if (q.Kind == "ssh-write-reset" || q.Kind == "timer-recovered" || q.Kind == "loki-rates") && i.Evidence[0].Source != "ssh-journal:"+n.Address {
			continue
		}
		if q.Kind == "" {
			if i.Key == i.Host+"|loki:"+i.Host {
				unbound = append(unbound, i)
			}
			continue
		}
		if q.Child != "" {
			v := i
			v.Unit = q.Child
			if p.allows(v, time.Now()) != nil {
				continue
			}
		}
		if !matchingProof(c.store, i, q, &q) {
			continue
		}
		if q.Kind == "latency" && time.Since(i.LastSeen) > time.Hour && core.HistoricalRoute(i, n.Address) {
			q.RouteSince = i.FirstSeen.Unix()
			q.Unit = strings.Split(i.Key, "|")[1]
		}
		if q.Kind == "latency" {
			q.Unit = strings.Split(i.Key, "|")[1]
		}
		queries[i.ID] = q
		candidates[i.ID] = i
		if len(queries) >= 64 {
			break
		}
	}
	if len(queries) == 0 {
		return
	}
	data, _ := json.Marshal(queries)
	if len(data) > 48000 {
		return
	}
	start := time.Now().UTC()
	sub, cancel := context.WithTimeout(ctx, 48*time.Second)
	defer cancel()
	var first map[string]string
	for pass := 0; pass < 2; pass++ {
		if pass == 1 {
			delay := time.Second
			for _, q := range queries {
				if q.Kind == "loki-query" || q.Kind == "loki-rates" || q.RouteSince > 0 {
					delay = 4 * time.Second
					break
				}
			}
			select {
			case <-sub.Done():
				return
			case <-time.After(delay):
			}
		}
		addr, cred, err := liveDemoTarget(c.store, c.runbooks.credentials, n.Host)
		if err != nil || addr != n.Address {
			return
		}
		// 기존 지연 기록에 환경 표식이 없더라도 검증 Pod의 컨테이너는 운영 종결에서 제외한다.
		for _, q := range queries {
			if q.Kind != "latency" {
				continue
			}
			scope, ok := validationFor(sub, n.Host, observabilityBundle{Address: addr, credential: cred})
			for id, item := range queries {
				if item.Kind != "latency" {
					continue
				}
				if !ok {
					delete(candidates, id)
					delete(queries, id)
					continue
				}
				if scope != nil {
					for _, cid := range scope.IDs {
						if cid == item.Container {
							delete(candidates, id)
							delete(queries, id)
						}
					}
				}
			}
			break
		}
		if len(queries) == 0 {
			return
		}
		data, _ = json.Marshal(queries)
		args := []string{"sudo", "-n", "python3", "-I", "-c", "'import base64;exec(base64.b64decode(\"" + base64.StdEncoding.EncodeToString([]byte(reviewProbe+"\n"+targetProbe)) + "\"))'", "reconcile", base64.StdEncoding.EncodeToString(data)}
		out, err := obsSSHCommand(sub, observabilityBundle{Address: addr, credential: cred}, args...).Output()
		var result map[string]string
		if err != nil || json.Unmarshal(out, &result) != nil || len(result) == 0 {
			return
		}
		if pass == 0 {
			first = result
			continue
		}
		v := c.automation.get()
		if sub.Err() != nil || !v.Enabled || v.Paused || !v.NonSystemd || !v.policyAuthorized() || v.Mode != "autonomous" || v.PolicyVersion != p.PolicyVersion {
			return
		}
		closed := map[string]core.Incident{}
		notes := map[string]string{}
		for id, i := range candidates {
			note := checkedObservation(queries[id], first[id], result[id])
			if note == "" || v.allows(i, time.Now()) != nil {
				continue
			}
			if child := queries[id].Child; child != "" {
				item := i
				item.Unit = child
				if v.allows(item, time.Now()) != nil {
					continue
				}
			}
			closed[id] = i
			notes[id] = note
		}
		if len(closed) > 0 {
			links := map[string]string{}
			for _, extra := range unbound {
				if v.allows(extra, time.Now()) != nil {
					continue
				}
				owner := ""
				for id, i := range closed {
					if queries[id].Kind == "root-denied" && pairedDenials(extra, i) {
						if owner != "" {
							owner = ""
							break
						}
						owner = id
					}
				}
				if owner != "" {
					closed[extra.ID] = extra
					links[extra.ID] = owner
					notes[extra.ID] = "모든 PAM 거부 기록이 같은 노드의 SSH 거부 기록과 일치 · " + owner
				}
			}
			if sub.Err() == nil {
				c.store.CloseLinkedObservations(n, closed, notes, links, start)
			}
		}
	}
}
