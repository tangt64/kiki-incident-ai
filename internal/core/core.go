package core

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Event struct {
	ID         string    `json:"id"`
	Cursor     string    `json:"cursor,omitempty"`
	Time       time.Time `json:"time"`
	Host       string    `json:"host"`
	Unit       string    `json:"unit,omitempty"`
	PID        string    `json:"pid,omitempty"`
	UID        string    `json:"uid,omitempty"`
	Command    string    `json:"command,omitempty"`
	Executable string    `json:"executable,omitempty"`
	Severity   string    `json:"severity"`
	Message    string    `json:"message"`
	Source     string    `json:"source"`
}

type Evidence struct {
	EventID string    `json:"event_id"`
	Time    time.Time `json:"time"`
	Message string    `json:"message"`
	Source  string    `json:"source"`
}

type Feedback struct {
	At         time.Time `json:"at"`
	Engineer   string    `json:"engineer"`
	Resolution string    `json:"resolution"`
	Verified   bool      `json:"verified"`
}

type Incident struct {
	ID             string     `json:"id"`
	Key            string     `json:"key"`
	Title          string     `json:"title"`
	Host           string     `json:"host"`
	Unit           string     `json:"unit,omitempty"`
	Status         string     `json:"status"`
	FirstSeen      time.Time  `json:"first_seen"`
	LastSeen       time.Time  `json:"last_seen"`
	Evidence       []Evidence `json:"evidence"`
	Diagnosis      string     `json:"diagnosis,omitempty"`
	Related        []string   `json:"related,omitempty"`
	ActionProposal string     `json:"action_proposal,omitempty"`
	ApprovedBy     string     `json:"approved_by,omitempty"`
	Feedback       []Feedback `json:"feedback,omitempty"`
	Demo           bool       `json:"demo,omitempty"`
	VerifiedAt     *time.Time `json:"verified_at,omitempty"`
}

type State struct {
	Events          []Event          `json:"events"`
	Incidents       []Incident       `json:"incidents"`
	RegisteredNodes []RegisteredNode `json:"registered_nodes,omitempty"`
	Inspections     []NodeInspection `json:"inspections,omitempty"`
}

type RegisteredNode struct {
	Host    string `json:"host"`
	Address string `json:"address,omitempty"`
}

type NodeStatus struct {
	Host            string    `json:"host"`
	Status          string    `json:"status"`
	ActiveIncidents int       `json:"active_incidents"`
	LastSeen        time.Time `json:"last_seen"`
	Address         string    `json:"address,omitempty"`
	Registered      bool      `json:"registered"`
}

func (s *Store) RegisterNode(host, address string) (RegisteredNode, error) {
	host, address = strings.TrimSpace(host), strings.TrimSpace(address)
	if len(host) < 1 || len(host) > 253 || strings.ContainsAny(host, " /\\\t\r\n?#@:") || host == "unknown" {
		return RegisteredNode{}, errors.New("valid node host is required")
	}
	if address != "" {
		if len(address) > 253 || strings.ContainsAny(address, " /\\\t\r\n?#@") {
			return RegisteredNode{}, errors.New("invalid node IP/DNS address")
		}
		if net.ParseIP(address) == nil {
			for _, part := range strings.Split(address, ".") {
				if len(part) == 0 || len(part) > 63 || strings.Trim(part, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" || part[0] == '-' || part[len(part)-1] == '-' {
					return RegisteredNode{}, errors.New("invalid node IP/DNS address")
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.RegisteredNodes) >= 100 {
		return RegisteredNode{}, errors.New("node registration limit reached")
	}
	for _, node := range s.state.RegisteredNodes {
		if strings.EqualFold(node.Host, host) {
			return RegisteredNode{}, errors.New("node is already registered")
		}
	}
	node := RegisteredNode{Host: host, Address: address}
	s.state.RegisteredNodes = append(s.state.RegisteredNodes, node)
	if err := s.save(); err != nil {
		s.state.RegisteredNodes = s.state.RegisteredNodes[:len(s.state.RegisteredNodes)-1]
		return RegisteredNode{}, err
	}
	return node, nil
}

type Store struct {
	mu    sync.Mutex
	path  string
	state State
}

func Open(path string) (*Store, error) {
	s := &Store{path: path, state: State{Events: []Event{}, Incidents: []Incident{}}}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil && len(b) > 0 {
		if err := json.Unmarshal(b, &s.state); err != nil {
			return nil, fmt.Errorf("read store: %w", err)
		}
	}
	return s, nil
}

func (s *Store) save() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".incident-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), s.path)
}

func newID(prefix string) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}

func (s *Store) Ingest(r io.Reader, source, host string, limit int) (int, error) {
	if limit <= 0 || limit > 10000 {
		return 0, errors.New("event limit must be 1..10000")
	}
	limited := &io.LimitedReader{R: r, N: (10 << 20) + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	now := time.Now().UTC()
	incoming := make([]Event, 0)
	for scanner.Scan() {
		if len(incoming) >= limit {
			return 0, errors.New("event limit exceeded")
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		e := Normalize(line, source, host, now)
		incoming = append(incoming, e)
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	if limited.N == 0 {
		return 0, errors.New("input exceeds 10 MiB")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := make(map[string]bool)
	for _, event := range s.state.Events {
		if event.Cursor != "" {
			seen[event.Source+"\x00"+event.Cursor] = true
		}
	}
	added := 0
	for _, event := range incoming {
		if event.Cursor != "" {
			key := event.Source + "\x00" + event.Cursor
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		s.state.Events = append(s.state.Events, event)
		added++
	}
	if added == 0 {
		return 0, nil
	}
	if err := s.save(); err != nil {
		return 0, err
	}
	return added, nil
}

func Normalize(line, source, host string, now time.Time) Event {
	e := Event{ID: newID("evt-"), Time: now, Host: host, Severity: "info", Message: line, Source: source}
	var raw map[string]json.RawMessage
	if json.Unmarshal([]byte(line), &raw) == nil && raw != nil {
		get := func(keys ...string) string {
			for _, k := range keys {
				var v string
				if json.Unmarshal(raw[k], &v) == nil && v != "" {
					return v
				}
			}
			return ""
		}
		if v := get("MESSAGE", "message"); v != "" {
			e.Message = v
		}
		e.Cursor = get("__CURSOR")
		if v := get("_HOSTNAME", "host"); v != "" {
			e.Host = v
		}
		// systemd manager messages run in init.scope; UNIT identifies the managed unit.
		e.Unit = get("UNIT", "_SYSTEMD_UNIT", "unit")
		e.PID = get("_PID")
		e.UID = get("_UID")
		e.Command = get("_COMM")
		e.Executable = get("_EXE")
		if v := get("PRIORITY", "priority"); v != "" {
			switch v {
			case "0", "1", "2", "3":
				e.Severity = "error"
			case "4":
				e.Severity = "warning"
			}
		}
		if v := get("__REALTIME_TIMESTAMP", "timestamp"); v != "" {
			if n, err := time.Parse(time.RFC3339Nano, v); err == nil {
				e.Time = n.UTC()
			} else if micros, err := strconv.ParseInt(v, 10, 64); err == nil {
				e.Time = time.UnixMicro(micros).UTC()
			}
		}
	}
	if e.Severity == "info" {
		lower := strings.ToLower(e.Message)
		if strings.Contains(lower, "failed") || strings.Contains(lower, "error") || strings.Contains(lower, "fatal") {
			e.Severity = "error"
		} else if strings.Contains(lower, "warning") || strings.Contains(lower, "warn") {
			e.Severity = "warning"
		}
	}
	if e.Host == "" {
		e.Host = "unknown"
	}
	return e
}

func (s *Store) Correlate() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := map[string]int{}
	seen := map[string]bool{}
	for i, v := range s.state.Incidents {
		if v.Status != "resolved" {
			index[v.Key] = i
		}
		for _, ev := range v.Evidence {
			seen[ev.EventID] = true
		}
	}
	count := 0
	for _, e := range s.state.Events {
		if seen[e.ID] || e.Severity == "info" {
			continue
		}
		key := e.Host + "|" + e.Unit
		if e.Unit == "" {
			key = e.Host + "|" + e.Source
		}
		i, ok := index[key]
		if !ok {
			demo := e.Source == "demo" && strings.HasPrefix(e.Host, "demo-") && e.Unit == "incident-demo-fault.service"
			s.state.Incidents = append(s.state.Incidents, Incident{ID: newID("inc-"), Key: key, Title: "Issue on " + key, Host: e.Host, Unit: e.Unit, Status: "open", FirstSeen: e.Time, LastSeen: e.Time, Evidence: []Evidence{}, Demo: demo})
			i = len(s.state.Incidents) - 1
			index[key] = i
			count++
		}
		v := &s.state.Incidents[i]
		v.Evidence = append(v.Evidence, Evidence{EventID: e.ID, Time: e.Time, Message: e.Message, Source: e.Source})
		if e.Time.After(v.LastSeen) {
			v.LastSeen = e.Time
		}
		if e.Time.Before(v.FirstSeen) {
			v.FirstSeen = e.Time
		}
	}
	return count, s.save()
}

func (s *Store) List() []Incident {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]Incident{}, s.state.Incidents...)
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

func (s *Store) Nodes() []NodeStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	byHost := map[string]*NodeStatus{}
	for _, registered := range s.state.RegisteredNodes {
		byHost[registered.Host] = &NodeStatus{Host: registered.Host, Address: registered.Address, Registered: true, Status: "미수집"}
	}
	for _, e := range s.state.Events {
		if e.Host == "" || e.Host == "unknown" {
			continue
		}
		n, ok := byHost[e.Host]
		if !ok {
			n = &NodeStatus{Host: e.Host, Status: "정상"}
			byHost[e.Host] = n
		}
		n.Status = "정상"
		if e.Time.After(n.LastSeen) {
			n.LastSeen = e.Time
		}
	}
	seenInspection := map[string]bool{}
	cutoff := time.Now().UTC().Add(-10 * time.Minute)
	for i := len(s.state.Inspections) - 1; i >= 0; i-- {
		check := s.state.Inspections[i]
		if seenInspection[check.Host] || check.At.Before(cutoff) {
			continue
		}
		seenInspection[check.Host] = true
		n, ok := byHost[check.Host]
		if !ok {
			n = &NodeStatus{Host: check.Host}
			byHost[check.Host] = n
		}
		if check.At.After(n.LastSeen) {
			n.LastSeen = check.At
		}
		switch check.Status {
		case "normal":
			n.Status = "정상"
		case "warning":
			n.Status = "주의"
		case "critical":
			n.Status = "장애"
		default:
			if n.Status == "" {
				n.Status = "미수집"
			}
		}
	}
	for _, incident := range s.state.Incidents {
		if incident.Status == "resolved" {
			continue
		}
		if n, ok := byHost[incident.Host]; ok {
			n.ActiveIncidents++
			n.Status = "장애"
		}
	}
	out := make([]NodeStatus, 0, len(byHost))
	for _, n := range byHost {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func (s *Store) Get(id string) (Incident, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.state.Incidents {
		if v.ID == id {
			return v, true
		}
	}
	return Incident{}, false
}

func (s *Store) Diagnose(id string) (Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		if len(v.Evidence) == 0 {
			return Incident{}, errors.New("no evidence")
		}
		if v.Status == "resolved" {
			return Incident{}, errors.New("resolved incident cannot be re-diagnosed")
		}
		if isDemoIncident(*v) {
			v.Diagnosis = "검증용 모의 서비스 장애 이벤트가 감지되었습니다. 실제 노드의 서비스 상태를 뜻하지 않습니다."
			v.ActionProposal = "승인 후 모의 서비스 상태를 복구하고 정상 상태를 검증"
		} else {
			v.Diagnosis = "장애 신호가 수집되었습니다. 현재 근거만으로 원인을 확정할 수 없습니다. 서비스 상태와 동일 시간대의 journal을 추가 확인하세요."
			v.ActionProposal = "관련 서비스 상태와 최근 journal을 읽기 전용으로 확인"
		}
		if v.Status != "approved" {
			v.Status = "analyzed"
		}
		if err := s.save(); err != nil {
			return Incident{}, err
		}
		return *v, nil
	}
	return Incident{}, os.ErrNotExist
}

func (s *Store) SetDiagnosis(id, diagnosis string) (Incident, error) {
	if strings.TrimSpace(diagnosis) == "" {
		return Incident{}, errors.New("diagnosis required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		if v.Status != "analyzed" && v.Status != "approved" {
			return Incident{}, errors.New("incident must be analyzed")
		}
		v.Diagnosis = diagnosis
		if err := s.save(); err != nil {
			return Incident{}, err
		}
		return *v, nil
	}
	return Incident{}, os.ErrNotExist
}

func (s *Store) Approve(id, engineer string) error {
	if strings.TrimSpace(engineer) == "" {
		return errors.New("engineer required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID == id {
			if v.Status != "analyzed" {
				return errors.New("incident must be analyzed")
			}
			v.ApprovedBy = engineer
			v.Status = "approved"
			return s.save()
		}
	}
	return os.ErrNotExist
}

func (s *Store) Learn(id, engineer, resolution string, verified bool) error {
	if strings.TrimSpace(engineer) == "" || strings.TrimSpace(resolution) == "" {
		return errors.New("engineer and resolution required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID == id {
			if verified && isDemoIncident(*v) {
				return errors.New("검증용 모의 Incident는 복구 버튼으로 검증하세요")
			}
			v.Feedback = append(v.Feedback, Feedback{At: time.Now().UTC(), Engineer: engineer, Resolution: resolution, Verified: verified})
			if verified {
				v.Status = "resolved"
			}
			return s.save()
		}
	}
	return os.ErrNotExist
}

func isDemoIncident(v Incident) bool {
	if v.Unit != "incident-demo-fault.service" || !strings.HasPrefix(v.Host, "demo-") {
		return false
	}
	for _, evidence := range v.Evidence {
		if evidence.Source == "demo" {
			return true
		}
	}
	return false
}

// RecoverDemo는 실제 노드에 명령을 보내지 않고 승인된 모의 장애만 복구·검증한다.
func (s *Store) RecoverDemo(id string) (Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		if !isDemoIncident(*v) {
			return Incident{}, errors.New("검증용 모의 Incident만 복구할 수 있습니다")
		}
		if v.Status != "approved" || v.ApprovedBy == "" {
			return Incident{}, errors.New("복구 전에 담당자 승인이 필요합니다")
		}
		now := time.Now().UTC()
		message := "검증용 모의 서비스가 정상 상태로 복구되었습니다 (실제 VM 변경 없음)"
		event := Event{ID: newID("evt-"), Time: now, Host: v.Host, Unit: v.Unit, Severity: "info", Message: message, Source: "demo"}
		s.state.Events = append(s.state.Events, event)
		v.Evidence = append(v.Evidence, Evidence{EventID: event.ID, Time: now, Message: message, Source: "demo"})
		v.Feedback = append(v.Feedback, Feedback{At: now, Engineer: v.ApprovedBy, Resolution: "모의 서비스 복구 후 정상 상태 확인", Verified: true})
		v.LastSeen = now
		v.VerifiedAt = &now
		v.Status = "resolved"
		if err := s.save(); err != nil {
			return Incident{}, err
		}
		return *v, nil
	}
	return Incident{}, os.ErrNotExist
}

func (s *Store) Retrieve(id string) ([]Incident, error) {
	target, ok := s.Get(id)
	if !ok {
		return nil, os.ErrNotExist
	}
	all := s.List()
	out := []Incident{}
	for _, v := range all {
		if v.ID != id && v.Status == "resolved" && (v.Unit == target.Unit && v.Unit != "" || v.Host == target.Host) {
			out = append(out, v)
		}
	}
	if len(out) > 5 {
		out = out[:5]
	}
	return out, nil
}
