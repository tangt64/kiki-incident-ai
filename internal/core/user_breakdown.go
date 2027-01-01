package core

import (
	"errors"
	"sort"
	"strings"
	"time"
)

const labManager = "user@1002.service"

func userKey(i Incident, code string) string {
	return i.Host + "|user-signal|" + labManager + "|" + code
}
func userScope(i Incident) bool {
	if i.Demo || i.EvidenceLiveDemo || i.Environment != "" || i.Host != "www.terminal-lab.kr" || i.NodeID == "" {
		return false
	}
	if userGroup(i) && i.Unit == labManager {
		return true
	}
	code := strings.TrimPrefix(i.Key, userKey(i, ""))
	return i.Unit == "" && domains[code].name != "" && i.Key == userKey(i, code)
}
func preserveUserChecks(v *Incident, e Event) {
	// 다음 검사 전까지 새 근거와 같은 종류의 과거 성공을 표시하지 않는다.
	check := *v
	check.LastSeen = e.Time
	k, _ := userSignal(check, Evidence{Process: e.Command, Container: e.Container, Source: e.Source, Message: e.Message, EventID: e.ID, Time: e.Time, Severity: e.Severity}, &HostHistory{})
	// 확인된 삭제 감사는 다른 서비스의 출력으로 무효화되지 않는다.
	// 새 관측 지연·마이그레이션 신호는 출처나 형식이 달라도 즉시 보류한다.
	// 보존한 근거는 표시용이다. 다음 검증은 대기열과 감사를 다시 읽는다.
	lower := strings.ToLower(e.Message)
	unrelated := !strings.Contains(lower, "migrat") && !strings.Contains(lower, "observation deferred") &&
		!strings.Contains(lower, "마이그레이션") && (e.Source == "loki:"+v.Host || strings.HasPrefix(e.Source, "ssh-journal:"))
	var saved []CauseReview
	for _, r := range v.CauseChecks {
		if r.Verified && r.ClosedAt != nil && r.Kind != k && (r.Domain == "" || unrelated && r.Domain == "migration" && r.Kind == domains["migration"].name && r.Count > 0 && !r.Last.IsZero() && r.FollowUp == "") {
			saved = append(saved, r)
		}
	}
	v.CauseChecks = saved
}

type nearEvent struct {
	at   time.Time
	code string
}

func userBreakdown(i Incident, es []Evidence) ([]CauseReview, *HostHistory, error) {
	h := &HostHistory{User: labManager, CPU: -1, Scoped: true, Groups: map[string][]Evidence{}}
	if i.Unit == "" {
		h.Source = i.UserSignalSource
	}
	if len(es) == 0 {
		return nil, nil, errors.New("사용자 근거 없음")
	}
	sort.SliceStable(es, func(a, b int) bool { return es[a].Time.Before(es[b].Time) })
	if !es[len(es)-1].Time.Equal(i.LastSeen) {
		return nil, nil, errors.New("사용자 근거 시각 불일치")
	}
	seen := map[string]bool{}
	codes := make([]string, len(es))
	near := map[string][]nearEvent{}
	for j, e := range es {
		loki := e.Source == "loki:"+i.Host && e.Process == "" && e.Container == ""
		if e.SessionUnit != "" || e.Time.IsZero() || e.EventID == "" || seen[e.EventID] || !loki && !strings.HasPrefix(e.Source, "ssh-journal:") {
			return nil, nil, errors.New("사용자 근거 출처·식별자 확인 필요")
		}
		seen[e.EventID] = true
		m := strings.TrimSpace(e.Message)
		if strings.ContainsAny(m, "\r\n") {
			continue
		}
		codes[j] = domainCode(e, loki, m)
		if e.Container != "" && codes[j] != "" {
			near[e.Container] = append(near[e.Container], nearEvent{e.Time, codes[j]})
		}
	}
	buckets := map[string]CauseReview{}
	byApp := i.Unit == "" && i.Key == userKey(i, "perf")
	owners := map[string]string{}
	for j, e := range es {
		k, n := userSignal(i, e, h)
		code := codes[j]
		m := strings.TrimSpace(e.Message)
		// 조각의 소유자는 동일 컨테이너와 같은 출력 구간에 있는 단일 원인으로 한정한다.
		if e.Process == "conmon" && containerUID.MatchString(e.Container) && e.Severity == "error" && (m == "}" || m == "" || code == "perf") {
			options := map[string]bool{}
			v := near[e.Container]
			for t := sort.Search(len(v), func(t int) bool { return !v[t].at.Before(e.Time.Add(-100 * time.Millisecond)) }); t < len(v) && v[t].at.Sub(e.Time) <= 100*time.Millisecond; t++ {
				switch v[t].code {
				case "db-auth", "db-init", "db-owner", "missions":
					if m == "" {
						options[v[t].code] = true
					}
				case "conflict", "unavailable", "heat", "perf":
					if m != "" {
						options[v[t].code] = true
					}
				}
			}
			if len(options) > 1 {
				delete(options, "perf")
			}
			if len(options) == 1 {
				for c := range options {
					code = c
				}
			}
			if m == "}" && code == "" {
				code = "fragment"
			}
		}
		if code != "" {
			k, n = domains[code].name, domains[code].note
			if byApp && code == "perf" && containerUID.MatchString(e.Container) && e.Process == "conmon" && e.Severity == "error" && e.Source == i.UserSignalSource {
				k += " · " + e.Container[:12]
				if prev := owners[k]; prev != "" && prev != e.Container {
					return nil, nil, errors.New("컨테이너 식별자 충돌")
				}
				if owners[k] == "" {
					h.AppIDs = append(h.AppIDs, e.Container)
					owners[k] = e.Container
				}
			}
			if code == "stopped" && len(h.Stopped) < 8 {
				cid := stoppedCID.FindStringSubmatch(m)[1]
				found := false
				for _, c := range h.Stopped {
					if c == cid {
						found = true
					}
				}
				if !found {
					h.Stopped = append(h.Stopped, cid)
				}
			}
		} else if !knownManagerSignal(k) {
			k, n = "미분류 사용자 근거", "대상 미확인 · 상위 장애 종결 보류"
		}
		b := buckets[k]
		if b.Count == 0 && code != "" {
			h.Services = append(h.Services, code)
		}
		b.Domain, b.Kind, b.Note, b.Last = code, k, n, e.Time
		b.Count++
		buckets[k] = b
		h.Groups[k] = append(h.Groups[k], e)
	}
	// Only full journal UUIDs from the registered SSH source. Never send log text.
	ids := map[string]bool{}
	for _, e := range h.Groups[domains["migration"].name] {
		if e.Source != h.Source || !strings.HasPrefix(h.Source, "ssh-journal:") {
			ids = nil
			break
		}
		ids[strings.TrimPrefix(strings.TrimSpace(e.Message), "[migration] observation deferred ")] = true
	}
	if len(ids) <= 16 {
		for id := range ids {
			h.Migrations = append(h.Migrations, id)
		}
		sort.Strings(h.Migrations)
	}
	var out []CauseReview
	for _, b := range buckets {
		for _, r := range i.CauseChecks {
			if knownManagerSignal(b.Kind) && b.Kind == r.Kind && r.Verified && r.ClosedAt != nil && r.Count == b.Count && b.Last.Equal(r.Last) {
				b = r
				break
			}
		}
		out = append(out, b)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Kind < out[b].Kind })
	if i.Unit == "" {
		for _, r := range out {
			if i.Key != userKey(i, r.Domain) || !verifiableDomain(r.Domain) {
				return out, nil, nil
			}
		}
		if byApp && (len(out) != len(h.AppIDs) || len(out) > 20) {
			return out, nil, nil
		}
		if followDomain(out[0].Domain) || byApp {
			h.Follow = followProbe(out[0].Domain, es, h.Source)
			if h.Follow == nil {
				return out, nil, nil
			}
		}
		if i.Key == userKey(i, "unavailable") {
			h.SessionApp = validationSessionFrame(es, h.Source)
			if h.SessionApp == "" {
				return out, nil, nil
			}
		}
	}
	return out, h, nil
}
func validationSessionFrame(es []Evidence, source string) string {
	if len(es) != len(slowFields) || !containerUID.MatchString(es[0].Container) || !strings.HasPrefix(source, "ssh-journal:") {
		return ""
	}
	for j, e := range es {
		m := strings.TrimSpace(e.Message)
		if e.Container != es[0].Container || e.Source != source || e.Process != "conmon" || e.Severity != "error" || e.Time.Before(es[0].Time) || e.Time.Sub(es[0].Time) > time.Second {
			return ""
		}
		switch j {
		case 4:
			if m != "method: 'GET'," {
				return ""
			}
		case 5:
			if m != "path: '/api/auth/session'," {
				return ""
			}
		case 6:
			if m != "status: 503," {
				return ""
			}
		default:
			if !slowFields[j].MatchString(m) {
				return ""
			}
		}
	}
	return es[0].Container
}
func knownManagerSignal(k string) bool {
	switch k {
	case UserBusHistory, UserPipeHistory, UserExitHistory, MinuteHistory, WorkerHistory:
		return true
	}
	return false
}
