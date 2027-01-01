package core

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

type CauseReview struct {
	FollowUp string     `json:"follow_up,omitempty"`
	Domain   string     `json:"domain,omitempty"`
	ClosedAt *time.Time `json:"closed_at,omitempty"`
	Kind     string     `json:"kind"`
	Count    int        `json:"count"`
	Last     time.Time  `json:"last"`
	Note     string     `json:"note"`
	Verified bool       `json:"verified"`
}

const CgroupMountCause = "SELinux cgroup2 마운트 충돌"
const cgroupWarning = "SELinux: mount invalid.  Same superblock, different security settings for (dev cgroup2, type cgroup2)"

func scopedMount(e Evidence) bool {
	return strings.HasPrefix(e.Source, "ssh-journal:") && e.Process == "" && e.Container == "" && e.Severity == "warning" && strings.TrimSpace(e.Message) == cgroupWarning
}

func classifyEvidence(i Incident, e Evidence) (string, string) {
	m := strings.TrimSpace(e.Message)
	switch {
	case i.Unit == "" && scopedMount(e) && (i.Key == i.Host+"|"+e.Source || i.Key == i.Host+"|"+e.Source+"|selinux-cgroup2"):
		return CgroupMountCause, "커널 로그와 동일 이미지의 후속 작업 검증 필요"
	case i.Unit == "podman-restart.service" && e.Process == "conmon" && strings.Contains(m, "failed mapping AST") && strings.Contains(m, "context canceled"):
		return "Loki 조회 취소", "동일 컨테이너의 실제 검색과 최신 로그 전진 확인 필요"
	case i.Unit == "session.scope" && strings.HasPrefix(m, "Read error from remote host ") && strings.HasSuffix(m, "Connection reset by peer"):
		return "SSH 연결 종료", "원본 세션 종료와 동일 출발지의 후속 인증 확인 필요"
	case i.Unit == "sshd.service" && e.Process == "sshd-session" && m == "error: send_error: write: Connection reset by peer":
		return "SSH 연결 종료", "상대측 연결 초기화 · sshd 설정·최근 접속과 재발 여부 확인"
	case i.Unit == "podman-restart.service" && e.Process == "conmon" && strings.Contains(m, "unable to get stream rates from ingester"):
		return "Loki 수집 지연", "동일 컨테이너와 수집 링·최신 로그 전진 여부 확인"
	case i.Unit == "kiki-keycloak-octavia-apply.service" && e.Process == "systemd":
		return "동기화 타이머", "후속 실행 결과와 재발 여부 확인"
	case i.Unit == "sshd.service" || strings.Contains(m, "password check failed"):
		return "SSH 인증 거부", "보안 검토 필요 · 접속 성공만으로 종결하지 않음"
	case strings.HasPrefix(i.Unit, "libpod-conmon-"):
		switch {
		case strings.Contains(m, "level=info "):
			return "Loki 정보 로그", "수집 경로와 최신 데이터 확인"
		case strings.Contains(m, "POST /loki/api/v1/push "):
			return "Loki 전송 실패", "최근 송신·수신 동시 확인"
		case strings.Contains(m, "failed mapping AST") && strings.Contains(m, "context canceled"):
			return "Loki 조회 취소", "실제 검색 확인"
		case strings.Contains(m, "unable to get stream rates from ingester") || strings.Contains(m, "auto-forgetting instance from the ring") || strings.Contains(m, "failed to query the ring to see if scheduler instance") || strings.Contains(m, "error asking ring for who should run the compactor"):
			return "Loki 링 오류", "수집·압축 링과 스케줄러 확인"
		}
	case IsLatency(i):
		return "HTTP 성공 응답 지연", "동일 경로 지연 재검증 또는 구버전 교체 확인 필요"
	case UserChild(i) != "":
		if len(UserChild(i)) > 74 {
			return "컨테이너 검사 실패", "동일 ID 상태 또는 종료·교체 이력 필요"
		}
		return "사용자 하위 작업 실패", "동일 작업의 후속 성공 기록 필요"
	case strings.Contains(m, "SELinux: mount invalid"):
		return "SELinux 마운트 충돌", "보안 설정 유지 · 마운트 요청 주체 확인 필요"
	case strings.Contains(m, "clocksource:") || strings.Contains(m, "rcu:"):
		return "커널 시계·RCU 지연", "호스트 지연 및 재발 여부 검토"
	case strings.Contains(m, "FATAL:") && strings.Contains(m, "role \"root\" does not exist"):
		return "DB 점검 계정 오류", "DB 상태 점검 및 인증 오류 재발 확인"
	case strings.Contains(m, "credit_beta_rollup") || strings.Contains(m, "s.ready=true") || strings.Contains(m, "STATEMENT:"):
		return "DB 스키마·쿼리", "스키마와 요청 버전 대조 필요"
	case e.Process == "pasta":
		return "사용자 네트워크 연결 종료", "해당 네트워크 경로 및 재발 여부 확인"
	case e.Process == "dbus-broker":
		return "사용자 D-Bus 연결 종료", "현재 사용자 버스와 재발 여부 확인"
	case strings.Contains(m, "[WARNING]") && strings.Contains(m, "Server portal_web/"):
		return "웹 프록시 전환", "백엔드 가용성 확인"
	case strings.Contains(m, "[WARNING]") && strings.Contains(m, "Proxy "):
		return "프록시 경로 경고", "개별 경로 재검증 필요"
	case strings.Contains(m, "[notice]"):
		return "웹 프로세스 수명주기", "재기동 전후 상태 확인"
	case strings.Contains(m, "[error]"):
		return "웹 요청 오류", "실패한 요청과 파일 대조 필요"
	case strings.Contains(m, "cinder-cleanup") || strings.Contains(m, "Keystone authentication") || strings.HasSuffix(i.Key, "|cinder-cleanup"):
		return "클라우드 정리 작업", "인증 및 동일 작업의 성공 기록 필요"
	case strings.Contains(m, "Failed to print table: Broken pipe"):
		return "상태 출력 파이프 종료", "사용자 서비스 조회 재검증"
	case strings.Contains(m, "[perf]") || strings.HasPrefix(m, "ms:") || strings.HasPrefix(m, "dbPool:") || strings.HasPrefix(m, "path:"):
		return "성능 관측", "요청 단위 분석 필요"
	}
	return "추가 확인", "미분류 근거 보존 · 임의 종결 금지"
}

// Read original evidence once per revision, outside the state write lock.
func (s *Store) CauseBreakdown(i Incident) ([]CauseReview, error) {
	rows, _, err := s.ReviewEvidence(i)
	return rows, err
}

func (s *Store) ReviewEvidence(i Incident) ([]CauseReview, *HostHistory, error) {
	var es []Evidence
	host := hostCandidate(i)
	scoped := userScope(i) && len(i.Evidence)+i.ArchivedEvidenceCount <= 12000
	var user *HostHistory
	if userGroup(i) && len(i.Evidence)+i.ArchivedEvidenceCount <= 2400 {
		user = &HostHistory{CPU: -1, User: i.Unit}
	}
	buckets := map[string]CauseReview{}
	add := func(e Evidence) {
		if scoped {
			es = append(es, e)
			return
		}
		if host && len(es) < 2400 {
			es = append(es, e)
		}
		var k, n string
		if user != nil {
			k, n = userSignal(i, e, user)
		}
		if k == "" {
			k, n = classifyEvidence(i, e)
		}
		b := buckets[k]
		b.Kind = k
		b.Note = n
		b.Count++
		if b.Last.Before(e.Time) {
			b.Last = e.Time
		}
		buckets[k] = b
	}
	count := 0
	for _, name := range i.EvidenceArchives {
		if filepath.Base(name) != name {
			return nil, nil, errors.New("invalid archive")
		}
		f, err := os.Open(filepath.Join(s.path+".evidence-archives", name))
		if err != nil {
			return nil, nil, err
		}
		z, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, nil, err
		}
		d := json.NewDecoder(z)
		for {
			var e Evidence
			err = d.Decode(&e)
			if err != nil {
				break
			}
			add(e)
			count++
		}
		z.Close()
		f.Close()
		if err != io.EOF {
			return nil, nil, err
		}
	}
	if count != i.ArchivedEvidenceCount || len(i.ClusterEvidence) > 0 {
		return nil, nil, errors.New("incomplete evidence")
	}
	for _, e := range i.Evidence {
		add(e)
	}
	if scoped {
		return userBreakdown(i, es)
	}
	if host {
		if rows, h := hostBreakdown(i, es); h != nil {
			return rows, h, nil
		}
	}
	out := []CauseReview{}
	for _, v := range buckets {
		out = append(out, v)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Kind < out[b].Kind })
	if user != nil {
		pending := false
		for j, r := range out {
			switch r.Kind {
			case UserBusHistory, UserPipeHistory, UserExitHistory, MinuteHistory, WorkerHistory:
				// 새 근거 수집 시 CauseChecks가 무효화된다. 같은 자료를 다시 확인하는 동안은
				// 이미 완료된 검증의 당시 시각과 범위를 유지한다.
				for _, old := range i.CauseChecks {
					if old.Kind == r.Kind && old.Last.Equal(r.Last) && old.Count == r.Count && old.Verified && old.ClosedAt != nil {
						out[j] = old
						break
					}
				}
				if !out[j].Verified {
					pending = true
				}
			}
		}
		if !pending {
			user = nil
		}
	}
	return out, user, nil
}
func (s *Store) SaveCauseChecks(n NodeStatus, items map[string]Incident, results map[string][]CauseReview, start time.Time) error {
	return s.SaveCauseChecksWithManager(n, items, results, start, nil)
}
func (s *Store) SaveCauseChecksWithManager(n NodeStatus, items map[string]Incident, results map[string][]CauseReview, start time.Time, proofs map[string]ManagerProof) error {
	complete := map[string]bool{}
	managers := map[string]*HostHistory{}
	for id, i := range items {
		complete[id] = s.completeHostReview(i, results[id], start)
		if p, ok := proofs[id]; ok {
			managers[id] = s.checkedUser(n, i, results[id], start, p)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	valid := false
	for _, x := range s.state.RegisteredNodes {
		if x.ID == n.NodeID && n.NodeID != "" && n.Host == x.Host && n.Address == x.Address {
			valid = true
		}
	}
	if !valid || now.Sub(start) < time.Second || now.Sub(start) > time.Minute {
		return errors.New("검증 대상 변경")
	}
	old := map[int]Incident{}
	existing := map[string]bool{}
	var children []Incident
	for _, v := range s.state.Incidents {
		if v.Status != "resolved" {
			existing[v.Key+"\x00"+v.NodeID] = true
		}
	}
	for j, v := range s.state.Incidents {
		prev, ok := items[v.ID]
		rows := results[v.ID]
		if !ok || len(rows) == 0 || v.Host != n.Host || v.NodeID != n.NodeID || v.Status != "open" && v.Status != "analyzed" || v.Demo || v.SecurityRule != nil || v.ClusterProvider != "" || v.Resource != nil || len(v.RunbookRuns) > 0 {
			continue
		}
		prev.ResponseDecision = v.ResponseDecision
		if !reflect.DeepEqual(prev, v) {
			continue
		}
		total := 0
		for idx := range rows {
			r := &rows[idx]
			r.ClosedAt = nil
			if !userCauseReady(v, *r, start) && ((r.Kind != CgroupMountCause && !complete[v.ID]) || !r.Verified || r.Count < 1 || r.Last.IsZero() || start.Sub(r.Last) < 15*time.Minute || v.Environment != "" || v.Unit != "" || !strings.HasPrefix(v.Key, v.Host+"|ssh-journal:")) {
				continue
			}
			r.ClosedAt = &now
			for _, oldRow := range v.CauseChecks {
				if oldRow.Kind == r.Kind && oldRow.Count == r.Count && r.Last.Equal(oldRow.Last) && oldRow.Verified && oldRow.ClosedAt != nil {
					r.ClosedAt = oldRow.ClosedAt
				}
			}
		}
		all := true
		hasPush := false
		hasRing := false
		for _, r := range rows {
			hasPush = hasPush || r.Kind == "Loki 전송 실패"
			hasRing = hasRing || r.Kind == "Loki 링 오류"
			total += r.Count
			all = all && r.Verified && strings.HasPrefix(r.Kind, "Loki ")
		}
		if total != len(v.Evidence)+v.ArchivedEvidenceCount || total == 0 {
			continue
		}
		if managers[v.ID] == nil && reflect.DeepEqual(v.CauseChecks, rows) && now.Sub(v.CauseCheckedAt) < 5*time.Minute {
			continue
		}
		old[j] = v
		v.CauseChecks = rows
		v.CauseCheckedAt = now
		if h := managers[v.ID]; h != nil {
			v.CauseChecks = append([]CauseReview(nil), rows...)
			if spawned, ok := finishUser(&v, h, now, start, existing); ok {
				children = append(children, spawned...)
			}
		}
		if complete[v.ID] {
			v.Status = "resolved"
			v.VerifiedAt = &now
			v.AgentReview = &SessionReview{Action: "close", Model: "cause-verifier", At: now, LastSeen: v.LastSeen, CheckedAt: start, Cause: "host-history", Reason: "보관분 포함 전체 근거 분류 · 원인별 후속 정상 및 미재발 검사 2회 통과 · 개별 검증 결과와 원본 기록 보존"}
		}
		if len(rows) == 1 && rows[0].Kind == CgroupMountCause && rows[0].ClosedAt != nil && !v.LastSeen.IsZero() && v.LastSeen.Equal(rows[0].Last) {
			v.Status = "resolved"
			v.VerifiedAt = &now
			v.AgentReview = &SessionReview{Action: "close", Model: "cause-verifier", At: now, LastSeen: v.LastSeen, CheckedAt: start, Cause: "selinux-cgroup2", Reason: rows[0].Note}
		}
		if all && hasPush && hasRing && strings.HasPrefix(v.Unit, "libpod-conmon-") && v.Environment == "" && !v.LastSeen.IsZero() && start.Sub(v.LastSeen) > time.Hour {
			v.Status = "resolved"
			v.VerifiedAt = &now
			v.AgentReview = &SessionReview{Action: "close", Model: "cause-verifier", At: now, LastSeen: v.LastSeen, CheckedAt: start, Cause: "loki", Reason: "Loki 수집·검색·링 독립 검증 2회 통과"}
		}
		s.state.Incidents[j] = v
	}
	if len(old) == 0 {
		return nil
	}
	size := len(s.state.Incidents)
	s.state.Incidents = append(s.state.Incidents, children...)
	if err := s.save(); err != nil {
		s.state.Incidents = s.state.Incidents[:size]
		for j, v := range old {
			s.state.Incidents[j] = v
		}
		return err
	}
	return nil
}
