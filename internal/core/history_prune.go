package core

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type PruneOptions struct {
	Hosts          []string  `json:"hosts"`
	Before         time.Time `json:"before"`
	IncludeUnknown bool      `json:"include_unknown"`
}
type PruneNode struct {
	Host      string    `json:"host"`
	RemovedAt time.Time `json:"removed_at,omitempty"`
	Reason    string    `json:"reason,omitempty"`
}
type PruneItem struct {
	ID        string `json:"id"`
	Host      string `json:"host"`
	Protected bool   `json:"protected"`
	Reason    string `json:"reason"`
}
type PruneFile struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type PrunePlan struct {
	Options       PruneOptions `json:"options"`
	Token         string       `json:"token"`
	Nodes         []PruneNode  `json:"nodes"`
	Items         []PruneItem  `json:"items"`
	Files         []PruneFile  `json:"files"`
	Incidents     int          `json:"incidents"`
	Tasks         int          `json:"tasks"`
	Events        int          `json:"events"`
	Inspections   int          `json:"inspections"`
	Messages      int          `json:"messages"`
	Jobs          int          `json:"jobs"`
	Bytes         int64        `json:"bytes"`
	Protected     int          `json:"protected"`
	ArchiveNotice string       `json:"archive_notice"`
}
type PruneAudit struct {
	At        time.Time `json:"at"`
	Actor     string    `json:"actor"`
	ExportID  string    `json:"export_id"`
	Token     string    `json:"token"`
	Hosts     []string  `json:"hosts"`
	Incidents int       `json:"incidents"`
	Files     int       `json:"files"`
	FileState string    `json:"file_state"`
	Warnings  []string  `json:"warnings,omitempty"`
}
type pruneSelection struct {
	plan      PrunePlan
	incidents map[string]bool
	tasks     map[string]bool
	hosts     map[string]bool
	jobs      map[string]bool
	state     State
}
type pruneExport struct {
	Token  string    `json:"token"`
	SHA256 string    `json:"sha256"`
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
}

func digestJSON(v any) string {
	b, _ := json.Marshal(v)
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

// HistoryNode counts live records only. Archive files can contain multiple hosts
// and must be inspected by the prune planner before they can be removed.
type HistoryNode struct {
	PruneNode
	Records  int `json:"records"`
	Verified int `json:"verified"`
}

func (s *Store) RemovedNodeHistory() []HistoryNode {
	return s.removedNodeHistory(false)
}

func (s *Store) RemovedNodeArchiveCandidates() []HistoryNode {
	return s.removedNodeHistory(true)
}

func (s *Store) removedNodeHistory(includeEmpty bool) []HistoryNode {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Never remove the tombstone: late journal events must remain blocked.
	counts, verified, incidents := map[string]int{}, map[string]int{}, map[string]int{}
	for _, i := range s.state.Incidents {
		counts[i.Host]++
		incidents[i.Host]++
		for _, f := range i.Feedback {
			if f.Verified {
				verified[i.Host]++
				break
			}
		}
	}
	for _, e := range s.state.Events {
		counts[e.Host]++
	}
	for _, c := range s.state.Inspections {
		counts[c.Host]++
	}
	for _, m := range s.state.AgentMessages {
		counts[m.Host]++
	}
	for _, j := range s.state.AnalysisJobs {
		counts[j.Host]++
	}
	for _, t := range s.state.GeneratedTasks {
		counts[t.Host]++
	}
	registered := map[string]bool{}
	for _, n := range s.state.RegisteredNodes {
		registered[n.Host] = true
	}
	out := []HistoryNode{}
	for h, removed := range s.state.RemovedNodes {
		// One verified incident protects the host-level logs. If all incidents
		// are verified, no remaining record can be pruned for this host.
		protectedOnly := verified[h] > 0 && verified[h] == incidents[h]
		if !removed || registered[h] || (!includeEmpty && (counts[h] == 0 || protectedOnly)) {
			continue
		}
		out = append(out, HistoryNode{PruneNode: PruneNode{Host: h, RemovedAt: s.state.RemovedNodeTimes[h]}, Records: counts[h], Verified: verified[h]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// Parse/decompress archives against a consistent copy without blocking live
// monitoring. Apply revalidates the current graph and cached archive hashes.
func (s *Store) pruneSnapshot() (*Store, error) {
	work := s.NodeWorkStatus()
	s.mu.Lock()
	var b bytes.Buffer
	e := writeState(&b, s.state)
	if s.pruneArchiveCache == nil {
		s.pruneArchiveCache = &pruneArchiveCache{entries: map[string]pruneArchiveIndex{}}
	}
	cache := s.pruneArchiveCache
	s.mu.Unlock()
	if e != nil {
		return nil, e
	}
	var state State
	if e = readState(&b, &state); e != nil {
		return nil, e
	}
	return &Store{path: s.path, state: state, pruneArchiveCache: cache, pruneWorkSnapshot: work}, nil
}
func (s *Store) PreviewPrune(o PruneOptions) (PrunePlan, error) {
	copy, e := s.pruneSnapshot()
	if e != nil {
		return PrunePlan{}, e
	}
	v, e := copy.pruneLocked(o, false)
	return v.plan, e
}

func (s *Store) pruneLocked(o PruneOptions, cachedOnly bool) (pruneSelection, error) {
	v := pruneSelection{incidents: map[string]bool{}, tasks: map[string]bool{}, hosts: map[string]bool{}, jobs: map[string]bool{}}
	v.plan = PrunePlan{Options: o, Nodes: []PruneNode{}, Items: []PruneItem{}, Files: []PruneFile{}}
	v.plan.ArchiveNotice = "보존 기록과 공유한 근거·혼합 노드·검사 한도 초과 원본 압축 파일·서비스 감사 기록·삭제 차단 표시는 유지됩니다. 내보내기 백업은 별도로 보관됩니다."
	if len(o.Hosts) == 0 || len(o.Hosts) > len(s.state.RemovedNodes) || o.Before.IsZero() || o.Before.After(time.Now().Add(-24*time.Hour)) || o.Before.Before(time.Now().AddDate(-10, 0, -1)) {
		return v, errors.New("삭제된 노드를 선택하고 1일~3650일 이전 기준을 지정하세요")
	}
	selected := map[string]bool{}
	reasons := map[string]string{}
	busy := map[string]bool{}
	work := s.pruneWorkSnapshot
	if work == nil {
		work = s.NodeWorkStatus()
	}
	for _, w := range work {
		if w.Host != "" {
			busy[w.Host] = true
		}
		if w.Waiting > 0 {
			return v, errors.New("대기 중인 노드 작업이 있어 정리를 보류합니다")
		}
	}
	for _, h := range o.Hosts {
		if selected[h] || !s.state.RemovedNodes[h] {
			return v, errors.New("현재 삭제된 노드만 중복 없이 선택하세요")
		}
		selected[h] = true
		at := s.state.RemovedNodeTimes[h]
		if at.IsZero() && !o.IncludeUnknown {
			reasons[h] = "삭제 시점 미상 · 명시적 포함 필요"
		} else if !at.IsZero() && !at.Before(o.Before) {
			reasons[h] = "삭제 후 보관 기간 미경과"
		}
		if busy[h] {
			reasons[h] = "원격 작업 진행 중"
		}
		v.plan.Nodes = append(v.plan.Nodes, PruneNode{Host: h, RemovedAt: at})
	}
	for _, n := range s.state.RegisteredNodes {
		if selected[n.Host] {
			return v, errors.New("현재 등록된 노드는 정리할 수 없습니다")
		}
	}
	for _, p := range s.state.ServiceProfiles {
		reasons[p.Resource.Host] = "서비스 프로필·감사 기록 연결 노드"
	}
	for _, j := range s.state.AnalysisJobs {
		if j.State == "queued" || j.State == "running" {
			reasons[j.Host] = "분석 작업 진행 중"
		} else if !j.FinishedAt.IsZero() && !j.FinishedAt.Before(o.Before) {
			reasons[j.Host] = "최근 분석 기록"
		}
		for _, r := range j.Observations {
			reasons[r.Host] = "분석의 관측 참조 연결"
		}
	}
	sort.Strings(v.plan.Options.Hosts)
	sort.Slice(v.plan.Nodes, func(i, j int) bool { return v.plan.Nodes[i].Host < v.plan.Nodes[j].Host })
	protected := map[string]string{}
	byID := map[string]Incident{}
	taskOwner := map[string]string{}
	for _, i := range s.state.Incidents {
		byID[i.ID] = i
		if !selected[i.Host] {
			continue
		}
		why := reasons[i.Host]
		if why == "" && (i.LastSeen.IsZero() || !i.LastSeen.Before(o.Before)) {
			why = "최근 활동 또는 시점 미상"
		}
		if i.Status == "approved" {
			why = "승인 상태 기록 · 진행 여부 재확인 필요"
		}
		if !i.AnalysisAt.IsZero() && !i.AnalysisAt.Before(o.Before) || i.VerifiedAt != nil && !i.VerifiedAt.Before(o.Before) || i.AutoApprovedAt != nil && !i.AutoApprovedAt.Before(o.Before) {
			why = "최근 진단·검증·승인 기록"
		}
		for _, run := range i.RunbookRuns {
			if !run.At.Before(o.Before) {
				why = "최근 실행 기록"
			}
		}
		for _, f := range i.Feedback {
			if !f.At.IsZero() && !f.At.Before(o.Before) {
				why = "최근 피드백 기록"
			}
			if f.Verified {
				why = "검증된 해결 지식·피드백 보존"
			}
		}
		if why != "" {
			protected[i.ID] = why
		}
		v.incidents[i.ID] = true
	}
	for _, t := range s.state.GeneratedTasks {
		taskOwner[t.ID] = t.IncidentID
		if v.incidents[t.IncidentID] && (t.Host != "" && t.Host != byID[t.IncidentID].Host || t.CreatedAt.IsZero() || t.Activity == "checking" || t.Activity == "executing" || t.Activity == "verifying" || t.Activity == "interrupted" || !t.CreatedAt.Before(o.Before) || !t.ActivityAt.IsZero() && !t.ActivityAt.Before(o.Before)) {
			protected[t.IncidentID] = "진행·중단·최근 작업 보존"
		}
		if v.incidents[t.IncidentID] {
			for _, run := range t.Runs {
				if !run.At.Before(o.Before) {
					protected[t.IncidentID] = "최근 실행 기록"
				}
			}
		}
	}
	for _, j := range s.state.AnalysisJobs {
		if v.incidents[j.IncidentID] && (j.Host != "" && j.Host != byID[j.IncidentID].Host || j.State == "queued" || j.State == "running" || !j.FinishedAt.IsZero() && !j.FinishedAt.Before(o.Before)) {
			protected[j.IncidentID] = "진행 또는 최근 분석 보존"
		}
	}
	// Close references transitively. A surviving record must never point into a
	// deleted incident/task graph, even when that graph spans removed hosts.
	for changed := true; changed; {
		changed = false
		protect := func(id string) {
			if v.incidents[id] && protected[id] == "" {
				protected[id] = "보존 기록의 참조 대상"
				changed = true
			}
		}
		protectMessage := func(m AgentMessage) {
			protect(m.IncidentID)
			protect(taskOwner[m.RoundID])
			if m.Execution != nil {
				protect(m.Execution.IncidentID)
			}
			if m.Grounding == nil {
				return
			}
			for _, id := range m.Grounding.IncidentIDs {
				protect(id)
			}
			for _, eid := range m.Grounding.EvidenceIDs {
				known := false
				for _, i := range s.state.Incidents {
					for _, e := range i.Evidence {
						if e.EventID == eid {
							protect(i.ID)
							known = true
						}
					}
				}
				for _, e := range s.state.Events {
					if e.ID == eid && selected[e.Host] {
						known = true
						reasons[e.Host] = "보존 기록의 이벤트 근거 참조"
						for _, i := range s.state.Incidents {
							if i.Host == e.Host {
								protect(i.ID)
							}
						}
					}
				}
				if !known {
					for _, i := range s.state.Incidents {
						if len(i.EvidenceArchives) > 0 {
							protect(i.ID)
						}
					}
				}
			}
		}
		for _, i := range s.state.Incidents {
			if !v.incidents[i.ID] || protected[i.ID] != "" {
				for _, id := range i.Related {
					protect(id)
				}
				for _, r := range i.KnowledgeReferences {
					protect(r.IncidentID)
				}
			}
		}
		for _, t := range s.state.GeneratedTasks {
			if !v.incidents[t.IncidentID] || protected[t.IncidentID] != "" {
				protect(taskOwner[t.ParentTaskID])
				for _, m := range t.Messages {
					protectMessage(m)
				}
			}
		}
		for _, j := range s.state.AnalysisJobs {
			if !v.incidents[j.IncidentID] || protected[j.IncidentID] != "" {
				protect(j.IncidentID)
				for _, m := range j.Messages {
					protectMessage(m)
				}
			}
		}
		for _, m := range s.state.AgentMessages {
			if !v.incidents[m.IncidentID] || protected[m.IncidentID] != "" || !selected[m.Host] || m.Host != byID[m.IncidentID].Host || m.At.IsZero() || !m.At.Before(o.Before) {
				protectMessage(m)
			}
		}
	}
	for id := range v.incidents {
		i := byID[id]
		why := protected[id]
		v.plan.Items = append(v.plan.Items, PruneItem{id, i.Host, why != "", why})
		if why != "" {
			delete(v.incidents, id)
			v.plan.Protected++
		}
	}
	sort.Slice(v.plan.Items, func(i, j int) bool { return v.plan.Items[i].ID < v.plan.Items[j].ID })
	for i := range v.plan.Nodes {
		if reasons[v.plan.Nodes[i].Host] != "" {
			v.plan.Nodes[i].Reason = reasons[v.plan.Nodes[i].Host]
		}
	}
	// Build the full-host set in linear time, even for an entire fleet.
	for h := range selected {
		if reasons[h] == "" {
			v.hosts[h] = true
		}
	}
	for _, i := range s.state.Incidents {
		if !v.incidents[i.ID] {
			delete(v.hosts, i.Host)
		}
	}
	keepRecent := func(host string, at time.Time) {
		if at.IsZero() || !at.Before(o.Before) {
			delete(v.hosts, host)
		}
	}
	for _, e := range s.state.Events {
		keepRecent(e.Host, e.Time)
	}
	for _, c := range s.state.Inspections {
		keepRecent(c.Host, c.At)
	}
	for _, m := range s.state.AgentMessages {
		keepRecent(m.Host, m.At)
	}
	for i := range v.plan.Nodes {
		n := &v.plan.Nodes[i]
		if !v.hosts[n.Host] && n.Reason == "" {
			n.Reason = "최근 활동·시점 미상 또는 보호 대상이 있어 노드 단위 로그를 보존합니다"
		}
	}
	v.state = s.state
	v.state.Incidents = filterPrune(s.state.Incidents, func(i Incident) bool { return v.incidents[i.ID] })
	for _, t := range s.state.GeneratedTasks {
		if v.incidents[t.IncidentID] {
			v.tasks[t.ID] = true
		}
	}
	v.state.GeneratedTasks = filterPrune(s.state.GeneratedTasks, func(t GeneratedTask) bool { return v.tasks[t.ID] })
	v.state.Events = filterPrune(s.state.Events, func(e Event) bool { return v.hosts[e.Host] })
	v.state.Inspections = filterPrune(s.state.Inspections, func(c NodeInspection) bool { return v.hosts[c.Host] })
	v.state.AgentMessages = filterPrune(s.state.AgentMessages, func(m AgentMessage) bool { return v.incidents[m.IncidentID] || v.hosts[m.Host] })
	for _, j := range s.state.AnalysisJobs {
		if v.incidents[j.IncidentID] || v.hosts[j.Host] {
			v.jobs[j.ID] = true
		}
	}
	v.state.AnalysisJobs = filterPrune(s.state.AnalysisJobs, func(j AnalysisJob) bool { return v.jobs[j.ID] })
	v.plan.Incidents = len(s.state.Incidents) - len(v.state.Incidents)
	v.plan.Tasks = len(s.state.GeneratedTasks) - len(v.state.GeneratedTasks)
	v.plan.Events = len(s.state.Events) - len(v.state.Events)
	v.plan.Inspections = len(s.state.Inspections) - len(v.state.Inspections)
	v.plan.Messages = len(s.state.AgentMessages) - len(v.state.AgentMessages)
	v.plan.Jobs = len(s.state.AnalysisJobs) - len(v.state.AnalysisJobs)
	// Evidence archives are deleted only when no remaining incident references it.
	keptFiles := map[string]bool{}
	for _, i := range v.state.Incidents {
		for _, f := range i.EvidenceArchives {
			keptFiles[f] = true
		}
	}
	files := map[string]bool{}
	for _, i := range s.state.Incidents {
		if v.incidents[i.ID] {
			for _, f := range i.EvidenceArchives {
				if !keptFiles[f] {
					files["evidence/"+f] = true
				}
			}
		}
	}
	archives, err := s.eventArchivesLocked()
	if err != nil {
		return v, err
	}
	for _, a := range archives {
		path := filepath.Join(s.path+".event-archives", a.Name)
		ok, e := s.prunableArchive(path, v.hosts, o.Before, cachedOnly)
		if e != nil {
			return v, e
		}
		if ok {
			files["events/"+a.Name] = true
		}
	}
	for f := range files {
		path, e := s.pruneFilePath(f)
		if e != nil {
			return v, e
		}
		sum, size, e := hashPruneFile(path)
		if e != nil {
			return v, e
		}
		v.plan.Files = append(v.plan.Files, PruneFile{f, size, sum})
		v.plan.Bytes += size
	}
	sort.Slice(v.plan.Files, func(i, j int) bool { return v.plan.Files[i].Name < v.plan.Files[j].Name })
	before, _ := json.Marshal(s.state)
	after, _ := json.Marshal(v.state)
	if len(before) > len(after) {
		v.plan.Bytes += int64(len(before) - len(after))
	}
	// Token covers exact deleted content and dependencies, not unrelated new polls.
	deleted := struct {
		Incidents []Incident
		Tasks     []GeneratedTask
		Events    []Event
		Checks    []NodeInspection
		Messages  []AgentMessage
		Jobs      []AnalysisJob
	}{
		filterPrune(s.state.Incidents, func(i Incident) bool { return !v.incidents[i.ID] }), filterPrune(s.state.GeneratedTasks, func(t GeneratedTask) bool { return !v.tasks[t.ID] }), filterPrune(s.state.Events, func(e Event) bool { return !v.hosts[e.Host] }), filterPrune(s.state.Inspections, func(c NodeInspection) bool { return !v.hosts[c.Host] }), filterPrune(s.state.AgentMessages, func(m AgentMessage) bool { return !(v.incidents[m.IncidentID] || v.hosts[m.Host]) }), filterPrune(s.state.AnalysisJobs, func(j AnalysisJob) bool { return !v.jobs[j.ID] }),
	}
	v.plan.Token = digestJSON(struct {
		Plan    PrunePlan
		Deleted any
	}{v.plan, deleted})
	return v, nil
}

func filterPrune[T any](items []T, remove func(T) bool) []T {
	out := make([]T, 0, len(items))
	for _, v := range items {
		if !remove(v) {
			out = append(out, v)
		}
	}
	return out
}
func hashPruneFile(path string) (string, int64, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return "", 0, e
	}
	if !info.Mode().IsRegular() {
		return "", 0, errors.New("정리 파일은 일반 파일이어야 합니다")
	}
	f, e := os.Open(path)
	if e != nil {
		return "", 0, e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, e
}
func (s *Store) pruneFilePath(name string) (string, error) {
	parts := strings.Split(name, "/")
	if len(parts) != 2 || filepath.Base(parts[1]) != parts[1] || strings.ContainsAny(parts[1], "/\\") || !strings.HasSuffix(parts[1], ".json.gz") {
		return "", errors.New("invalid prune file")
	}
	suffix := ""
	if parts[0] == "events" && strings.HasPrefix(parts[1], "events-") {
		suffix = ".event-archives"
	}
	if parts[0] == "evidence" && strings.HasPrefix(parts[1], "evidence-") {
		suffix = ".evidence-archives"
	}
	if suffix == "" {
		return "", errors.New("invalid prune file")
	}
	dir := s.path + suffix
	// Compare path components, not spelling: Windows can expand short names
	// and change path casing, and the default store path may be relative.
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	for current := abs; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", errors.New("보관 경로 링크는 정리하지 않습니다")
		}
		if filepath.Dir(current) == current {
			break
		}
	}
	return filepath.Join(abs, parts[1]), nil
}

type pruneArchiveIndex struct {
	Hash     string
	Hosts    map[string]time.Time
	Count    int
	Complete bool
	Opaque   bool
}
type pruneArchiveCache struct {
	mu      sync.Mutex
	entries map[string]pruneArchiveIndex
}

func (s *Store) prunableArchive(path string, hosts map[string]bool, before time.Time, cachedOnly bool) (bool, error) {
	if len(hosts) == 0 {
		return false, nil
	}
	hash, _, e := hashPruneFile(path)
	if e != nil {
		return false, e
	}
	cache := s.pruneArchiveCache
	if cache == nil {
		cache = &pruneArchiveCache{entries: map[string]pruneArchiveIndex{}}
		s.pruneArchiveCache = cache
	}
	cache.mu.Lock()
	index, found := cache.entries[path]
	cache.mu.Unlock()
	if found && index.Hash == hash {
		if index.Opaque {
			return false, nil
		}
		for host, at := range index.Hosts {
			if !hosts[host] || !at.Before(before) {
				return false, nil
			}
		}
		if index.Complete {
			return index.Count > 0, nil
		}
	}
	if !found || index.Hash != hash || !index.Complete {
		if cachedOnly {
			return false, errors.New("원본 보관 파일이 변경되었습니다. 예상 조회를 다시 수행하세요")
		}
		f, e := os.Open(path)
		if e != nil {
			return false, e
		}
		defer f.Close()
		z, e := gzip.NewReader(f)
		if e != nil {
			return false, e
		}
		defer z.Close()
		limited := &io.LimitedReader{R: z, N: 128 << 20}
		d := json.NewDecoder(limited)
		tok, e := d.Token()
		if e != nil || tok != json.Delim('[') {
			return false, errors.New("원본 보관 파일 배열 확인 실패")
		}
		index = pruneArchiveIndex{Hash: hash, Hosts: map[string]time.Time{}, Complete: true}
		for d.More() {
			var event Event
			if e = d.Decode(&event); e != nil {
				if limited.N <= 0 {
					index.Opaque = true
					index.Complete = false
					break
				}
				return false, e
			}
			at := event.Time
			if at.IsZero() {
				at = time.Now().AddDate(100, 0, 0)
			}
			if at.After(index.Hosts[event.Host]) {
				index.Hosts[event.Host] = at
			}
			index.Count++
			if !hosts[event.Host] || !at.Before(before) {
				index.Complete = false
				break
			}
		}
		if index.Complete {
			if _, e = d.Token(); e != nil {
				if limited.N <= 0 {
					index.Opaque = true
					index.Complete = false
				} else {
					return false, e
				}
			}
			var extra any
			if index.Complete {
				if e = d.Decode(&extra); e != io.EOF {
					return false, errors.New("원본 보관 파일 후행 데이터 확인 실패")
				}
			}
		}
		cache.mu.Lock()
		cache.entries[path] = index
		cache.mu.Unlock()
	}
	if index.Opaque || !index.Complete {
		return false, nil
	}
	if index.Count == 0 {
		return false, nil
	}
	for host, at := range index.Hosts {
		if !hosts[host] || !at.Before(before) {
			return false, nil
		}
	}
	return true, nil
}

func (p PrunePlan) hasTargets() bool {
	return p.Incidents+p.Tasks+p.Events+p.Inspections+p.Messages+p.Jobs+len(p.Files) > 0
}

func (s *Store) ExportPrune(o PruneOptions, token string) (string, error) {
	copy, e := s.pruneSnapshot()
	if e != nil {
		return "", e
	}
	return copy.exportPrune(o, token)
}
func (s *Store) exportPrune(o PruneOptions, token string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.pruneLocked(o, false)
	if e != nil {
		return "", e
	}
	if !v.plan.hasTargets() || token == "" || token != v.plan.Token {
		return "", errors.New("정리 대상 변경 · 예상 조회를 다시 수행하세요")
	}
	dir := s.path + ".prune-exports"
	if e = os.MkdirAll(dir, 0700); e != nil {
		return "", e
	}
	id := newID("prune-")
	f, e := os.OpenFile(filepath.Join(dir, id+".tar.gz"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return "", e
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(f.Name())
		}
	}()
	z := gzip.NewWriter(f)
	t := tar.NewWriter(z)
	add := func(name string, b []byte) error {
		if e := t.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(b))}); e != nil {
			return e
		}
		_, e := t.Write(b)
		return e
	}
	b, _ := json.Marshal(s.state)
	if e = add("state.json", b); e != nil {
		return "", e
	}
	b, _ = json.Marshal(v.plan)
	if e = add("plan.json", b); e != nil {
		return "", e
	}
	for _, item := range v.plan.Files {
		p, e := s.pruneFilePath(item.Name)
		if e != nil {
			return "", e
		}
		b, e := os.ReadFile(p)
		if e != nil {
			return "", e
		}
		if e = add(item.Name, b); e != nil {
			return "", e
		}
	}
	if e = t.Close(); e != nil {
		return "", e
	}
	if e = z.Close(); e != nil {
		return "", e
	}
	if e = f.Sync(); e != nil {
		return "", e
	}
	if e = f.Close(); e != nil {
		return "", e
	}
	hash, _, e := hashPruneFile(f.Name())
	if e != nil {
		return "", e
	}
	meta := pruneExport{token, hash, id, time.Now().UTC()}
	b, _ = json.Marshal(meta)
	if e = os.WriteFile(filepath.Join(dir, id+".json"), b, 0600); e != nil {
		return "", e
	}
	ok = true
	return id, nil
}
func (s *Store) OpenPruneExport(id string) (*os.File, error) {
	if !validPruneID(id) {
		return nil, errors.New("invalid export id")
	}
	return os.Open(filepath.Join(s.path+".prune-exports", id+".tar.gz"))
}
func validPruneID(id string) bool {
	return strings.HasPrefix(id, "prune-") && len(id) == 22 && strings.Trim(id[6:], "0123456789abcdef") == ""
}
func (s *Store) ApplyPrune(o PruneOptions, token, exportID, actor string) (PruneAudit, error) {
	copy, e := s.pruneSnapshot()
	if e != nil {
		return PruneAudit{}, e
	}
	if _, e = copy.pruneLocked(o, false); e != nil {
		return PruneAudit{}, e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := PruneAudit{}
	v, e := s.pruneLocked(o, true)
	if e != nil {
		return a, e
	}
	if !v.plan.hasTargets() || token == "" || token != v.plan.Token || !validPruneID(exportID) {
		return a, errors.New("정리 대상 변경 또는 유효하지 않은 백업")
	}
	b, e := os.ReadFile(filepath.Join(s.path+".prune-exports", exportID+".json"))
	if e != nil {
		return a, e
	}
	var meta pruneExport
	if json.Unmarshal(b, &meta) != nil || meta.Token != token || meta.ID != exportID {
		return a, errors.New("현재 정리 예상과 일치하는 내보내기 백업이 필요합니다")
	}
	sum, _, e := hashPruneFile(filepath.Join(s.path+".prune-exports", exportID+".tar.gz"))
	if e != nil || sum != meta.SHA256 {
		return a, errors.New("내보내기 백업 검증 실패")
	}
	a = PruneAudit{At: time.Now().UTC(), Actor: actor, ExportID: exportID, Token: token, Hosts: v.plan.Options.Hosts, Incidents: v.plan.Incidents, Files: len(v.plan.Files), FileState: "pending"}
	v.state.PruneHistory = append(append([]PruneAudit(nil), s.state.PruneHistory...), a)
	previous := s.state
	s.state = v.state
	if e = s.save(); e != nil {
		s.state = previous
		return PruneAudit{}, e
	}
	// Commit state first. A crash can leave an orphan archive, never a live record
	// pointing to a deleted archive. Failed removals are reported and preserved.
	for _, item := range v.plan.Files {
		p, e := s.pruneFilePath(item.Name)
		if e == nil {
			sum, _, checkErr := hashPruneFile(p)
			if checkErr != nil {
				e = checkErr
			} else if sum != item.SHA256 {
				e = errors.New("파일 변경으로 삭제 보류")
			} else {
				e = os.Remove(p)
			}
		}
		if e != nil {
			a.Warnings = append(a.Warnings, item.Name+": "+e.Error())
		}
	}
	a.FileState = "completed"
	if len(a.Warnings) > 0 {
		a.FileState = "partial"
	}
	s.state.PruneHistory[len(s.state.PruneHistory)-1] = a
	if e := s.save(); e != nil {
		a.Warnings = append(a.Warnings, "최종 파일 정리 결과 저장 실패: "+e.Error())
	}
	return a, nil
}
