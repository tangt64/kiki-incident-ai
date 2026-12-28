package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"os"
	"regexp"
	"strings"
	"time"
)

//go:embed validation_inventory.py
var validationInventory string

//go:embed target_probe.py
var targetProbe string

type targetQuery struct {
	Validation *core.ValidationScope `json:"validation,omitempty"`
	Unit       string                `json:"unit,omitempty"`
	Child      string                `json:"child,omitempty"`
	Mount      bool                  `json:"mount,omitempty"`
	Latency    string                `json:"latency,omitempty"`
	At         int64                 `json:"at"`
	Hash       string                `json:"hash"`
	Scope      string                `json:"scope"`
	Units      []string              `json:"units"`
	IDs        []string              `json:"ids"`
}
type targetFacts struct {
	validation                                *core.ValidationScope
	Proof                                     string
	Detail                                    string
	Boot                                      int64
	Related, Owners                           []string
	Journal, PS, Runtime, Systemd             bool
	Matches                                   int
	Comm, Processes, States, Deps, Containers []string
}

var scopeName = regexp.MustCompile(`^[a-zA-Z0-9_.@:-]{1,160}\.scope$`)
var unitFailure = regexp.MustCompile(`(?i)(?:^|failed to start |dependency failed for )([a-z0-9_@.:-]+\.service)(?:: (?:failed|main process exited|control process exited)|[. ]?$)`)
var fullContainer = regexp.MustCompile("^[0-9a-f]{64}$")
var containerRef = regexp.MustCompile(`\b(?:libpod-|container[ :=]+)([0-9a-f]{64})\b`)

func targetSignals(i core.Incident) (string, targetQuery) {
	q := targetQuery{Unit: i.Unit, Child: core.UserChild(i)}
	if core.IsLatency(i) {
		q.Latency = observedTarget(i).Container
	}
	if inspectUnitPattern.MatchString(i.Unit) {
		q.Units = []string{i.Unit}
	}
	if id := containerID(i.Unit); id != "" {
		q.IDs = []string{id}
	}
	if scopeName.MatchString(i.Unit) {
		q.Scope = i.Unit
	}
	labels := []string{}
	unique := func(list []string, s string) []string {
		for _, v := range list {
			if s == v {
				return list
			}
		}
		if len(list) < 4 {
			return append(list, s)
		}
		return list
	}
	for _, e := range i.Evidence {
		if fullContainer.MatchString(e.Container) {
			q.IDs = unique(q.IDs, e.Container)
		}
		msg := strings.TrimSpace(e.Message)
		if msg == "" {
			continue
		}
		if e.Time.Unix() > q.At && !e.Time.After(time.Now()) {
			q.At = e.Time.Unix()
			q.Hash = fmt.Sprintf("%x", sha256.Sum256([]byte(msg)))
		}
		lower := strings.ToLower(msg)
		switch {
		case strings.Contains(lower, "a password is required") && strings.Contains(lower, "command="):
			labels = unique(labels, "sudo 권한 인증 실패")
			continue
		case strings.Contains(lower, "unix_listener: cannot bind"):
			labels = unique(labels, "UNIX 소켓 바인딩 실패")
		case strings.Contains(lower, "password check failed for user"):
			labels = unique(labels, "계정 인증 실패")
		case strings.Contains(lower, "selinux: mount invalid"):
			label := "SELinux 마운트 충돌"
			if strings.Contains(lower, "cgroup2") {
				label += " (cgroup2)"
				q.Mount = true
			}
			labels = unique(labels, label)
		}
		if m := unitFailure.FindStringSubmatch(msg); m != nil && inspectUnitPattern.MatchString(m[1]) {
			q.Units = unique(q.Units, m[1])
		}
		if m := containerRef.FindStringSubmatch(msg); m != nil {
			q.IDs = unique(q.IDs, m[1])
		}
	}
	labels = append(labels, q.Units...)
	if len(labels) == 0 {
		labels = append(labels, "원인 미확정")
	}
	return strings.Join(labels, ", "), q
}

func targetSummary(label string, f *targetFacts) string {
	parts := []string{"대상 분석", label}
	if f == nil {
		return strings.Join(parts, " · ") + " · 실시간 대조 불가, 추정으로 조치하지 않음"
	}
	if !f.Journal {
		parts = append(parts, "journal 조회 불가")
	} else if f.Matches == 0 {
		parts = append(parts, "동시각 journal 일치 없음")
	} else {
		parts = append(parts, fmt.Sprintf("journal 일치 %d건", f.Matches))
	}
	for _, v := range []struct {
		name  string
		items []string
	}{{"발생 프로세스", f.Comm}, {"현재 프로세스 소속", f.Processes}, {"컨테이너", f.Containers}, {"systemd", f.States}, {"실패 의존성", f.Deps}} {
		if len(v.items) > 0 {
			parts = append(parts, v.name+" "+strings.Join(v.items, ", "))
		}
	}
	if !f.PS {
		parts = append(parts, "프로세스 조회 불가")
	}
	if !f.Runtime {
		parts = append(parts, "컨테이너 조회 불가")
	}
	if !f.Systemd {
		parts = append(parts, "systemd 조회 불가")
	}
	if len(f.States)+len(f.Containers) > 1 || len(f.Comm) > 1 {
		parts = append(parts, "복수 후보")
	}
	if len(f.States)+len(f.Containers) == 0 {
		parts = append(parts, "서비스 연결 미확정")
	}
	return strings.Join(parts, " · ") + " · 검토 전용"
}

// The sweep owns this cache. Never rewrite the execution target from inferred identities.
type discoveryBatch struct {
	answers  map[string]sessionAnswer
	auth     map[string]bool
	captured time.Time
	groups   map[string][]core.Incident
	seen     map[string]bool
	facts    map[string]*targetFacts
}

func (b *discoveryBatch) discover(ctx context.Context, c *conversationCoordinator, n core.NodeStatus, i core.Incident, p automationConfig) string {
	label, _ := targetSignals(i)
	if !p.NonSystemd || !p.policyAuthorized() {
		return label + " · 확장 점검 정책 확인 필요"
	}
	if !b.seen[i.Host] {
		b.seen[i.Host] = true
		var queries []targetQuery
		var ids []string
		var items []core.Incident
		for _, item := range b.groups[i.Host] {
			if item.Demo || item.ClusterProvider != "" || item.SecurityRule != nil || !core.IncidentMatchesNode(item, n) || p.allows(item, time.Now()) != nil {
				continue
			}
			_, q := targetSignals(item)
			if q.At == 0 {
				continue
			}
			queries = append(queries, q)
			ids = append(ids, item.ID)
			items = append(items, item)
		}
		for start := 0; start < len(ids) && ctx.Err() == nil; start += 32 {
			stop := min(start+32, len(ids))
			a, cred, err := liveDemoTarget(c.store, c.runbooks.credentials, i.Host)
			if err != nil || a != n.Address || a == "" {
				break
			}
			for j := start; j < stop; j++ {
				if userUnit.MatchString(queries[j].Unit) && queries[j].Child == "" {
					scope, ok := validationFor(ctx, i.Host, observabilityBundle{Address: a, credential: cred})
					if !ok {
						return "검증 Pod 소속 확인 필요"
					}
					queries[j].Validation = scope
				}
			}
			data, _ := json.Marshal(queries[start:stop])
			args := []string{"sudo", "-n", "python3", "-I", "-c", "'import base64;exec(base64.b64decode(\"" + base64.StdEncoding.EncodeToString([]byte(targetProbe)) + "\"))'", base64.StdEncoding.EncodeToString(data)}
			sub, cancel := context.WithTimeout(ctx, 26*time.Second)
			var out []byte
			if remote := c.runbooks.taskRemote; remote != nil {
				out, err = remote(sub, a, cred, args...)
			} else {
				out, err = obsSSHCommand(sub, observabilityBundle{Address: a, credential: cred}, args...).Output()
			}
			cancel()
			var rows []targetFacts
			if err != nil || json.Unmarshal(out, &rows) != nil || len(rows) != stop-start {
				continue
			}
			if b.captured.IsZero() {
				b.captured = time.Now().UTC()
			}
			samples := map[string]core.RuntimeObservation{}
			for j := range rows {
				rows[j].validation = queries[start+j].Validation
				b.facts[ids[start+j]] = &rows[j]
				item := items[start+j]
				if item.Observation == nil {
					label, _ := targetSignals(item)
					summary := targetSummary(label, &rows[j]) + " · 현재 프로세스 " + strings.Join(rows[j].Owners, ", ") + " · 의존성 " + strings.Join(rows[j].Related, ", ")
					samples[item.ID] = core.RuntimeObservation{At: b.captured, SignalAt: item.LastSeen, Summary: summary}
				}
			}
			if err := c.store.CaptureObservations(items[start:stop], a, samples); err != nil {
				for id := range samples {
					delete(b.facts, id)
				}
			}
		}
	}
	latest, ok := c.store.Get(i.ID)
	a, _, err := liveDemoTarget(c.store, c.runbooks.credentials, i.Host)
	if err != nil || a != n.Address || !ok || !latest.LastSeen.Equal(i.LastSeen) || latest.NodeID != i.NodeID || latest.Status == "resolved" {
		return "대상 변경 · 다시 확인 필요"
	}
	return targetSummary(label, b.facts[i.ID])
}

func validationFor(ctx context.Context, node string, bundle observabilityBundle) (*core.ValidationScope, bool) {
	for _, entry := range strings.Split(os.Getenv("INCIDENT_VALIDATION_PODS"), ",") {
		host, pod, ok := strings.Cut(entry, "=")
		if !ok || host != node {
			continue
		}
		if !fullContainer.MatchString(pod) {
			return nil, false
		}
		sub, cancel := context.WithTimeout(ctx, 10*time.Second)
		raw, err := obsSSHCommand(sub, bundle, "python3", "-I", "-c", "'import base64;exec(base64.b64decode(\""+base64.StdEncoding.EncodeToString([]byte(validationInventory))+"\"))'", pod).Output()
		cancel()
		var v core.ValidationScope
		if err != nil || json.Unmarshal(raw, &v) != nil || v.Pod != pod || len(v.IDs) == 0 {
			return nil, false
		}
		return &v, true
	}
	return nil, true
}

func (c *conversationCoordinator) verifyPAM(ctx context.Context, n core.NodeStatus, g []core.Incident, p automationConfig) string {
	const hold = "PAM 세션 종료·사용자 버스·최근 3분 무재발 확인 필요"
	allowed := func() bool {
		v := c.automation.get()
		if !v.Enabled || v.Mode != "autonomous" || !v.NonSystemd || !v.policyAuthorized() || v.PolicyVersion != p.PolicyVersion {
			return false
		}
		for _, i := range g {
			if !core.IsPAMReleaseFailure(i) || v.allows(i, time.Now()) != nil || time.Since(i.LastSeen) < 3*time.Minute {
				return false
			}
			for _, e := range i.Evidence {
				if e.SessionUnit != "" {
					item := i
					item.Unit = e.SessionUnit
					if v.allows(item, time.Now()) != nil {
						return false
					}
				}
			}
		}
		return true
	}
	if !allowed() || c.runbooks == nil || c.runbooks.credentials == nil {
		return hold
	}
	a, cred, err := liveDemoTarget(c.store, c.runbooks.credentials, n.Host)
	if err != nil || a != n.Address {
		return hold
	}
	sub, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	checked := time.Now().UTC()
	args := []string{"sudo", "-n", "python3", "-I", "-c", "'import base64;exec(base64.b64decode(\"" + base64.StdEncoding.EncodeToString([]byte(targetProbe)) + "\"))'", "verify-pam"}
	out, err := obsSSHCommand(sub, observabilityBundle{Address: a, credential: cred}, args...).Output()
	var sessions []string
	if err != nil || json.Unmarshal(out, &sessions) != nil || len(sessions) == 0 {
		return hold
	}
	active := map[string]bool{}
	for _, u := range sessions {
		if !scopeName.MatchString(u) {
			return hold
		}
		active[u] = true
	}
	if sub.Err() != nil || !allowed() || c.store.ClosePAMGroup(n, g, checked, active) != nil {
		return hold
	}
	return "PAM 세션 종료 검증 완료"
}
