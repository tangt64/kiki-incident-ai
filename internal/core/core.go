package core

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Event struct {
	Container  string    `json:"container,omitempty"`
	NodeID     string    `json:"node_id,omitempty"`
	ID         string    `json:"id"`
	Cursor     string    `json:"cursor,omitempty"`
	Time       time.Time `json:"time"`
	Host       string    `json:"host"`
	SourceHost string    `json:"source_host,omitempty"`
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
	FirstObserved    string `json:"first_observed,omitempty"`
	RepeatCount      int    `json:"repeat_count,omitempty"`
	MemoryPressure   bool   `json:"memory_pressure,omitempty"`
	RootDiskPressure bool   `json:"root_disk_pressure,omitempty"`

	SessionUnit string    `json:"session_unit,omitempty"`
	Process     string    `json:"process,omitempty"`
	Container   string    `json:"container,omitempty"`
	Severity    string    `json:"severity,omitempty"`
	EventID     string    `json:"event_id"`
	Time        time.Time `json:"time"`
	Message     string    `json:"message"`
	Source      string    `json:"source"`
}

type Feedback struct {
	At         time.Time `json:"at"`
	Engineer   string    `json:"engineer"`
	Resolution string    `json:"resolution"`
	Verified   bool      `json:"verified"`
}

type RunbookRun struct {
	AutomaticRepair []AutomaticRepairStep `json:"automatic_repair,omitempty"`
	At              time.Time             `json:"at"`
	Mode            string                `json:"mode"`
	Runbook         string                `json:"runbook"`
	Target          string                `json:"target"`
	Fingerprint     string                `json:"fingerprint,omitempty"`
	ExitCode        int                   `json:"exit_code"`
	Output          string                `json:"output"`
}

type AutomaticRepairStep struct {
	At             time.Time `json:"at"`
	Stage          string    `json:"stage"`
	Classification string    `json:"classification,omitempty"`
	Action         string    `json:"action"`
	Success        bool      `json:"success"`
}

type Incident struct {
	ArchivedServiceEvidence bool                 `json:"archived_service_evidence,omitempty"`
	UserSignalSource        string               `json:"user_signal_source,omitempty"`
	CauseChecks             []CauseReview        `json:"cause_checks,omitempty"`
	CauseCheckedAt          time.Time            `json:"cause_checked_at,omitempty"`
	Environment             string               `json:"environment,omitempty"`
	TaskRefs                map[string]string    `json:"container_task_refs,omitempty"`
	Resource                *ResourceOutcome     `json:"resource_lifecycle,omitempty"`
	Observation             *RuntimeObservation  `json:"runtime_observation,omitempty"`
	AgentReview             *SessionReview       `json:"agent_review,omitempty"`
	ClusterEvidence         []Evidence           `json:"cluster_evidence,omitempty"`
	ClusterObservedAt       *time.Time           `json:"cluster_observed_at,omitempty"`
	ClusterEvidenceVersion  uint64               `json:"cluster_evidence_version,omitempty"`
	AnalyzedClusterVersion  uint64               `json:"analyzed_cluster_evidence_version,omitempty"`
	ClusterProvider         string               `json:"cluster_provider,omitempty"`
	ClusterScope            string               `json:"cluster_scope,omitempty"`
	SecurityRule            *SecurityRuleState   `json:"security_rule,omitempty"`
	NodeID                  string               `json:"node_id,omitempty"`
	AutopilotApproved       bool                 `json:"autopilot_approved,omitempty"`
	AutopilotPolicyVersion  string               `json:"autopilot_policy_version,omitempty"`
	EvidenceLiveDemo        bool                 `json:"evidence_live_demo,omitempty"`
	EvidenceArchives        []string             `json:"evidence_archives,omitempty"`
	ArchivedEvidenceCount   int                  `json:"archived_evidence_count,omitempty"`
	ArchivedEvidenceLevels  []string             `json:"archived_evidence_levels,omitempty"`
	KnowledgeReferences     []KnowledgeReference `json:"knowledge_references,omitempty"`
	KnowledgeControl        *KnowledgeControl    `json:"knowledge_control,omitempty"`
	ID                      string               `json:"id"`
	Key                     string               `json:"key"`
	Title                   string               `json:"title"`
	Host                    string               `json:"host"`
	Unit                    string               `json:"unit,omitempty"`
	Status                  string               `json:"status"`
	FirstSeen               time.Time            `json:"first_seen"`
	LastSeen                time.Time            `json:"last_seen"`
	Evidence                []Evidence           `json:"evidence"`
	AnalysisEvidenceCount   int                  `json:"analysis_evidence_count,omitempty"`
	AnalysisAt              time.Time            `json:"analysis_at,omitempty"`
	AnalysisEvidenceAt      time.Time            `json:"analysis_evidence_at,omitempty"`
	AnalysisRunAt           time.Time            `json:"analysis_run_at,omitempty"`
	Diagnosis               string               `json:"diagnosis,omitempty"`
	DiagnosisSource         string               `json:"diagnosis_source,omitempty"`
	ResponseDecision        *ResponseDecision    `json:"response_decision,omitempty"`
	Related                 []string             `json:"related,omitempty"`
	ActionProposal          string               `json:"action_proposal,omitempty"`
	ApprovedBy              string               `json:"approved_by,omitempty"`
	AutoApprovedFingerprint string               `json:"auto_approved_fingerprint,omitempty"`
	AutoApprovedAt          *time.Time           `json:"auto_approved_at,omitempty"`
	AutoApprovedBy          string               `json:"auto_approved_by,omitempty"`
	Feedback                []Feedback           `json:"feedback,omitempty"`
	RunbookRuns             []RunbookRun         `json:"runbook_runs,omitempty"`
	Demo                    bool                 `json:"demo,omitempty"`
	DemoScenario            string               `json:"demo_scenario,omitempty"`
	VerifiedAt              *time.Time           `json:"verified_at,omitempty"`
}

func (s *Store) RecordRunbook(id string, run RunbookRun) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		if s.state.Incidents[i].ID == id {
			for j := range s.state.GeneratedTasks {
				task := &s.state.GeneratedTasks[j]
				if task.IncidentID == id && (run.Runbook == "generated-"+task.Engine+"-"+task.Unit || task.Engine == "ansible" && run.Runbook == "generated-service-restart") && run.Fingerprint == task.Fingerprint {
					task.Runs = append(task.Runs, run)
					if len(task.Runs) > 20 {
						task.Runs = task.Runs[len(task.Runs)-20:]
					}
				}
			}
			s.state.Incidents[i].RunbookRuns = append(s.state.Incidents[i].RunbookRuns, run)
			if len(s.state.Incidents[i].RunbookRuns) > 20 {
				s.state.Incidents[i].RunbookRuns = s.state.Incidents[i].RunbookRuns[len(s.state.Incidents[i].RunbookRuns)-20:]
			}
			return s.save()
		}
	}
	return os.ErrNotExist
}

func (s *Store) AuthorizeAutoRemediation(id, fingerprint, operator string) error {
	if len(fingerprint) != 64 || strings.TrimSpace(operator) == "" || len(operator) > 100 {
		return errors.New("valid fingerprint and operator required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		incident := &s.state.Incidents[i]
		if incident.ID != id {
			continue
		}
		if incident.Status != "approved" || incident.ApprovedBy == "" {
			return errors.New("incident approval required")
		}
		previous := *incident
		now := time.Now().UTC()
		incident.AutoApprovedFingerprint = fingerprint
		incident.AutoApprovedAt = &now
		incident.AutoApprovedBy = strings.TrimSpace(operator)
		if err := s.save(); err != nil {
			*incident = previous
			return err
		}
		return nil
	}
	return os.ErrNotExist
}

type State struct {
	SecurityScanBindings    map[string]SecurityScanBinding   `json:"security_scan_bindings,omitempty"`
	ServiceRecoveryGrants   []ServiceRecoveryGrant           `json:"service_recovery_grants,omitempty"`
	ServiceRecoveryAttempts []ServiceRecoveryAttempt         `json:"service_recovery_attempts,omitempty"`
	ServiceRecoveryBudgets  map[string]ServiceRecoveryBudget `json:"service_recovery_budgets,omitempty"`
	ServiceObservations     []ServiceObservation             `json:"service_observations,omitempty"`
	ServiceProfiles         []ServiceProfile                 `json:"service_profiles,omitempty"`
	AnalysisJobs            []AnalysisJob                    `json:"analysis_jobs,omitempty"`
	CorrelatedEventIDs      []string                         `json:"correlated_event_ids,omitempty"`
	ArchivedEventKeys       []string                         `json:"archived_event_keys,omitempty"`
	Events                  []Event                          `json:"events"`
	Incidents               []Incident                       `json:"incidents"`
	RegisteredNodes         []RegisteredNode                 `json:"registered_nodes,omitempty"`
	RemovedNodeTimes        map[string]time.Time             `json:"removed_node_times,omitempty"`
	PruneHistory            []PruneAudit                     `json:"prune_history,omitempty"`
	RemovedNodes            map[string]bool                  `json:"removed_nodes,omitempty"`
	Inspections             []NodeInspection                 `json:"inspections,omitempty"`
	AgentMessages           []AgentMessage                   `json:"agent_messages,omitempty"`
	NodeReadiness           map[string]NodeReadiness         `json:"node_readiness,omitempty"`
	GeneratedTasks          []GeneratedTask                  `json:"generated_tasks,omitempty"`
}

type AgentExecution struct {
	ID         string    `json:"id"`
	Host       string    `json:"host"`
	IncidentID string    `json:"incident_id"`
	Address    string    `json:"address"`
	Port       int       `json:"port"`
	Engine     string    `json:"engine"`
	Mode       string    `json:"mode"`
	State      string    `json:"state"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
}
type AnswerGrounding struct {
	AsOf        time.Time `json:"as_of"`
	IncidentIDs []string  `json:"incident_ids"`
	EvidenceIDs []string  `json:"evidence_ids"`
	Limits      []string  `json:"limits"`
}
type AgentMessage struct {
	AnalysisJobID string           `json:"analysis_job_id,omitempty"`
	Grounding     *AnswerGrounding `json:"grounding,omitempty"`
	AgentName     string           `json:"agent_name,omitempty"`
	Execution     *AgentExecution  `json:"execution,omitempty"`
	ID            string           `json:"id"`
	RoundID       string           `json:"round_id"`
	At            time.Time        `json:"at"`
	Role          string           `json:"role"`
	Source        string           `json:"source,omitempty"`
	ContextHash   string           `json:"context_hash,omitempty"`
	Host          string           `json:"host,omitempty"`
	IncidentID    string           `json:"incident_id,omitempty"`
	Text          string           `json:"text"`
}

func (s *Store) AddAgentMessage(message AgentMessage) (AgentMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if message.ID == "" {
		message.ID = newID("msg-")
	}
	if message.At.IsZero() {
		message.At = time.Now().UTC()
	}
	if text := []rune(message.Text); len(text) > 1200 {
		message.Text = string(text[:1200])
	}
	previousTasks := append([]GeneratedTask{}, s.state.GeneratedTasks...)
	for i := range s.state.GeneratedTasks {
		t := &s.state.GeneratedTasks[i]
		if message.RoundID == t.ID || message.IncidentID != "" && message.IncidentID == t.IncidentID {
			t.Messages = append(append([]AgentMessage{}, t.Messages...), message)
			if len(t.Messages) > 100 {
				t.Messages = t.Messages[len(t.Messages)-100:]
			}
		}
	}
	previous := append([]AgentMessage{}, s.state.AgentMessages...)
	s.state.AgentMessages = append(s.state.AgentMessages, message)
	s.state.AgentMessages = retainAgentMessages(s.state.AgentMessages)
	if err := s.save(); err != nil {
		s.state.AgentMessages = previous
		s.state.GeneratedTasks = previousTasks
		return AgentMessage{}, err
	}
	return message, nil
}

func (s *Store) RecentAgentMessages(limit int, hosts ...string) []AgentMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 || limit > 100 {
		limit = 60
	}
	// Fold older repeated messages as well, so an upgraded server does not
	// display the same conclusion from every previous polling round.
	latest := make(map[string]string)
	visible := make([]AgentMessage, 0, len(s.state.AgentMessages))
	for _, message := range s.state.AgentMessages {
		if len(hosts) > 0 && hosts[0] != "" && message.Host != hosts[0] {
			continue
		}
		if message.Role == "user" || message.Role == "assistant" {
			visible = append(visible, message)
			continue
		}
		key := message.Role + "\x00" + message.Host + "\x00" + message.IncidentID
		if latest[key] == message.Text {
			continue
		}
		latest[key] = message.Text
		visible = append(visible, message)
	}
	start := len(visible) - limit
	if start < 0 {
		start = 0
	}
	return append([]AgentMessage{}, visible[start:]...)
}

type RegisteredNode struct {
	ID           string    `json:"id,omitempty"`
	RegisteredAt time.Time `json:"registered_at,omitempty"`
	Host         string    `json:"host"`
	Address      string    `json:"address,omitempty"`
}

type NodeStatus struct {
	PreviousRegistration bool      `json:"previous_registration,omitempty"`
	NodeID               string    `json:"node_id,omitempty"`
	Host                 string    `json:"host"`
	Status               string    `json:"status"`
	ActiveIncidents      int       `json:"active_incidents"`
	CurrentIncidents     int       `json:"current_incidents"`
	ReviewIncidents      int       `json:"review_incidents"`
	LastSeen             time.Time `json:"last_seen"`
	Address              string    `json:"address,omitempty"`
	Registered           bool      `json:"registered"`
	LastCollected        time.Time `json:"last_collected,omitempty"`
	LastChecked          time.Time `json:"last_checked,omitempty"`
	CollectionState      string    `json:"collection_state"`
	StatusReason         string    `json:"status_reason"`
}

func (s *Store) RegisterNode(host, address string) (RegisteredNode, error) {
	host, address = strings.TrimSpace(host), strings.TrimSpace(address)
	if len(host) < 1 || len(host) > 253 || strings.ContainsAny(host, " /\\\t\r\n?#@:") || host == "unknown" {
		return RegisteredNode{}, errors.New("valid node host is required")
	}
	if err := validateNodeAddress(address); err != nil {
		return RegisteredNode{}, err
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
	node := RegisteredNode{ID: newID("node-"), RegisteredAt: time.Now().UTC(), Host: host, Address: address}
	oldRemoved := s.state.RemovedNodes[host]
	oldIncidents, oldEvents, oldChecks := s.state.Incidents, s.state.Events, s.state.Inspections
	s.state.RegisteredNodes = append(s.state.RegisteredNodes, node)
	if !oldRemoved && s.state.RemovedNodeTimes[host].IsZero() {
		s.adoptNodeRecordsLocked(node)
	}
	delete(s.state.RemovedNodes, host)
	if err := s.save(); err != nil {
		s.state.RegisteredNodes = s.state.RegisteredNodes[:len(s.state.RegisteredNodes)-1]
		s.state.Incidents, s.state.Events, s.state.Inspections = oldIncidents, oldEvents, oldChecks
		if oldRemoved {
			s.state.RemovedNodes[host] = true
		}
		return RegisteredNode{}, err
	}
	return node, nil
}

func validateNodeAddress(address string) error {
	if address == "" {
		return nil
	}
	if len(address) > 253 || strings.ContainsAny(address, " /\\\t\r\n?#@") {
		return errors.New("invalid node IP/DNS address")
	}
	if net.ParseIP(address) == nil {
		for _, part := range strings.Split(address, ".") {
			if len(part) == 0 || len(part) > 63 || strings.Trim(part, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" || part[0] == '-' || part[len(part)-1] == '-' {
				return errors.New("invalid node IP/DNS address")
			}
		}
	}
	return nil
}

func (s *Store) UpdateNodeAddress(host, address string) (RegisteredNode, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return RegisteredNode{}, errors.New("node address is required")
	}
	if err := validateNodeAddress(address); err != nil {
		return RegisteredNode{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.RegisteredNodes {
		if s.state.RegisteredNodes[i].Host != host {
			continue
		}
		previous := s.state.RegisteredNodes[i].Address
		s.state.RegisteredNodes[i].Address = address
		if err := s.save(); err != nil {
			s.state.RegisteredNodes[i].Address = previous
			return RegisteredNode{}, err
		}
		return s.state.RegisteredNodes[i], nil
	}
	return RegisteredNode{}, os.ErrNotExist
}

func (s *Store) RemoveNode(host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.RemovedNodes[host] {
		return nil
	}
	found := false
	previous := append([]RegisteredNode{}, s.state.RegisteredNodes...)
	remaining := []RegisteredNode{}
	for _, node := range previous {
		if node.Host == host {
			found = true
		} else {
			remaining = append(remaining, node)
		}
	}
	for _, event := range s.state.Events {
		if event.Host == host {
			found = true
			break
		}
	}
	for _, check := range s.state.Inspections {
		if check.Host == host {
			found = true
			break
		}
	}
	if !found {
		return os.ErrNotExist
	}
	if s.state.RemovedNodes == nil {
		s.state.RemovedNodes = map[string]bool{}
	}
	readiness, hadReadiness := s.state.NodeReadiness[host]
	s.state.RegisteredNodes = remaining
	s.state.RemovedNodes[host] = true
	if s.state.RemovedNodeTimes == nil {
		s.state.RemovedNodeTimes = map[string]time.Time{}
	}
	oldRemovedTime, hadRemovedTime := s.state.RemovedNodeTimes[host]
	s.state.RemovedNodeTimes[host] = time.Now().UTC()
	delete(s.state.NodeReadiness, host)
	oldServiceGrants := s.state.ServiceRecoveryGrants
	for _, profile := range s.state.ServiceProfiles {
		if profile.Resource.Host == host {
			s.revokeServiceGrantsLocked(profile.ID, "node removed")
		}
	}
	if err := s.save(); err != nil {
		s.state.ServiceRecoveryGrants = oldServiceGrants
		s.state.RegisteredNodes = previous
		delete(s.state.RemovedNodes, host)
		if hadRemovedTime {
			s.state.RemovedNodeTimes[host] = oldRemovedTime
		} else {
			delete(s.state.RemovedNodeTimes, host)
		}
		if hadReadiness {
			s.state.NodeReadiness[host] = readiness
		}
		return err
	}
	return nil
}

func (s *Store) IsNodeRemoved(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.RemovedNodes[host]
}

type Store struct {
	monitor              monitorIndex
	validation           map[string]ValidationScope
	slot                 string
	previous             os.FileInfo
	pruneArchiveCache    *pruneArchiveCache
	observationFreshness time.Duration
	workMu               sync.Mutex
	work                 map[string]*nodeWorkGate
	workChanged          chan struct{}
	pruneWorkSnapshot    []NodeWork
	mu                   sync.Mutex
	path                 string
	state                State
}

func Open(path string) (*Store, error) {
	s := &Store{path: path, state: State{Events: []Event{}, Incidents: []Incident{}}}
	f, err := os.Open(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		readErr := readState(f, &s.state)
		// Restart reconciliation may replace this file. Windows requires the
		// reader to be closed before that replacement can succeed.
		closeErr := f.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read store: %w", readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close store: %w", closeErr)
		}
	}
	if err := s.migrateNodeIDs(); err != nil {
		return nil, err
	}
	if err := s.migrateClusterEvidence(); err != nil {
		return nil, err
	}
	if err := s.interruptServiceRecoveries(); err != nil {
		return nil, err
	}
	s.publishMonitorLocked()
	return s, nil
}

var deltaSave func(*Store) error

// ReleaseStaging only unlinks the previous inode from our last atomic exchange.
// Other stores, abandoned writes and the published database are never swept.
func (s *Store) ReleaseStaging() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.releaseStagingLocked()
}

func (s *Store) releaseStagingLocked() error {
	name, expected := s.slot, s.previous
	s.slot, s.previous = "", nil
	if name == "" || expected == nil || filepath.Dir(name) != filepath.Dir(s.path) ||
		!strings.HasPrefix(filepath.Base(name), ".incident-block-") {
		return nil
	}
	info, err := os.Lstat(name)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	live, err := os.Lstat(s.path)
	if err != nil {
		return err
	}
	if !live.Mode().IsRegular() || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		!os.SameFile(info, expected) || os.SameFile(info, live) || info.Size() != expected.Size() || !info.ModTime().Equal(expected.ModTime()) {
		return nil
	}
	return os.Remove(name)
}

func (s *Store) save() error {
	var err error
	if deltaSave != nil && os.Getenv("KIKI_DELTA_SAVE") == "1" {
		err = deltaSave(s)
	} else {
		err = s.saveFull()
	}
	if err == nil {
		s.publishMonitorLocked()
	}
	return err
}
func (s *Store) saveFull() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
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
	if err = writeState(f, s.state); err != nil {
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
	return s.ingest(r, source, host, limit, false)
}

// IngestGateway uses the configured target name as the node identity while
// preserving the hostname reported by the remote journal.
func (s *Store) IngestGateway(r io.Reader, source, host string, limit int) (int, error) {
	return s.ingest(r, source, host, limit, true)
}

func (s *Store) ingest(r io.Reader, source, host string, limit int, targetHost bool) (int, error) {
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
		if targetHost && host != "" && e.Host != host {
			e.SourceHost, e.Host = e.Host, host
		}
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
	identities := map[string]bool{}
	for _, key := range s.state.ArchivedEventKeys {
		identities[key] = true
	}
	for _, event := range s.state.Events {
		identities[eventIdentity(event)] = true
		if event.Cursor != "" {
			seen[event.Source+"\x00"+event.Cursor] = true
		}
	}
	added := 0
	originalLen := len(s.state.Events)
	for _, event := range incoming {
		event.NodeID = s.eventNodeIDLocked(event.Host, event.Time)
		if s.state.RemovedNodes[event.Host] {
			continue
		}
		identity := eventIdentity(event)
		if identities[identity] {
			continue
		}
		identities[identity] = true
		if event.Cursor != "" {
			key := event.Source + "\x00" + event.Cursor
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		if len(s.state.Events) >= retentionPolicy().MaxEvents*2 {
			s.state.Events = s.state.Events[:originalLen]
			return 0, errors.New("원본 이벤트 저장 한도에 도달했습니다. 보관 정책·보관 파일을 확인하세요")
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

func eventDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func Normalize(line, source, host string, now time.Time) Event {
	e := Event{ID: newID("evt-"), Time: now, Host: host, Severity: "info", Message: line, Source: source}
	structuredSeverity := false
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
		e.Container = get("CONTAINER_ID_FULL")
		e.Executable = get("_EXE")
		if v := get("PRIORITY", "priority"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 7 {
				structuredSeverity = true
			}
			switch v {
			case "0", "1", "2":
				e.Severity = "critical"
			case "3":
				e.Severity = "error"
			case "4":
				e.Severity = "warning"
			}
		}
		if !structuredSeverity {
			for _, key := range []string{"PRIORITY", "priority"} {
				var n int
				if json.Unmarshal(raw[key], &n) == nil && len(raw[key]) > 0 && string(raw[key]) != "null" && n >= 0 && n <= 7 {
					structuredSeverity = true
					if n <= 2 {
						e.Severity = "critical"
					} else if n == 3 {
						e.Severity = "error"
					} else if n == 4 {
						e.Severity = "warning"
					}
					break
				}
			}
		}
		if !structuredSeverity {
			switch strings.ToLower(get("level", "severity")) {
			case "info", "debug", "notice":
				structuredSeverity = true
			case "warn", "warning":
				e.Severity = "warning"
				structuredSeverity = true
			case "error", "fatal", "critical":
				e.Severity = "error"
				structuredSeverity = true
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
	if e.Severity == "info" && !structuredSeverity {
		lower := strings.ToLower(e.Message)
		if match := messageLevel.FindStringSubmatch(lower); len(match) > 1 {
			switch match[1] {
			case "info", "debug", "notice":
				structuredSeverity = true
			case "warn", "warning":
				e.Severity = "warning"
				structuredSeverity = true
			case "error", "fatal", "critical":
				e.Severity = "error"
				structuredSeverity = true
			}
		}
		lower = benignFailureCount.ReplaceAllString(lower, " ")
		if !structuredSeverity && failureWord.MatchString(lower) {
			e.Severity = "error"
		} else if !structuredSeverity && warningWord.MatchString(lower) {
			e.Severity = "warning"
		}
	}
	if e.Host == "" {
		e.Host = "unknown"
	}
	return e
}

var messageLevel = regexp.MustCompile(`\blevel[=:]\s*(info|debug|notice|warning|warn|error|fatal|critical)\b`)
var benignFailureCount = regexp.MustCompile(`\b(?:no|without|zero|0)\s+(?:errors?|failures?|failed(?:\s+(?:services?|units?|tasks?))?|warnings?)\b|\b(?:errors?|failures?|failed|warnings?)\s*[=:]\s*0\b`)
var failureWord = regexp.MustCompile(`\b(?:error|errors|failed|failure|fatal|panic)\b`)
var warningWord = regexp.MustCompile(`\b(?:warning|warnings|warn)\b`)

func (s *Store) Correlate() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := map[string]int{}
	seen := map[string]bool{}
	for _, id := range s.state.CorrelatedEventIDs {
		seen[id] = true
	}
	for i, v := range s.state.Incidents {
		if v.Status != "resolved" {
			if scope, ok := s.validation[v.Host+"|"+v.NodeID]; ok && IsLatency(v) {
				scope.classifyLatency(&s.state.Incidents[i], time.Now())
			}
			key := v.Key
			if IsPAMReleaseFailure(v) {
				key = v.Host + "|pam-login-release"
			}
			if child := UserChild(v); child != "" {
				key = v.Host + "|" + v.Unit + "|user-unit|" + child
			}
			index[key+"\x00"+v.NodeID] = i
		}
		for _, ev := range v.Evidence {
			seen[ev.EventID] = true
		}
	}
	count := 0
	latency := latencyEvents(s.state.Events)
	for pos, e := range s.state.Events {
		if (e.Command == "conmon" && e.Severity == "error" && MonitorSuccess(e.Message)) || s.state.RemovedNodes[e.Host] || seen[e.ID] || e.Severity == "info" || (e.Unit == "podman-restart.service" && RoutineMonitorLog(e.Source, e.Message, e.Severity)) {
			continue
		}
		key := e.Host + "|" + e.Unit
		if child := ChildFailure(e.Unit, e.Message); child != "" {
			key += "|user-unit|" + child
		}
		if e.Unit == "" {
			key = e.Host + "|" + e.Source
		}
		session := ""
		title := "Issue on " + key
		if e.Unit == "" && e.NodeID != "" && scopedMount(Evidence{Source: e.Source, Process: e.Command, Container: e.Container, Severity: e.Severity, Message: e.Message}) {
			key += "|selinux-cgroup2"
			title = "SELinux cgroup2 마운트 충돌 · " + e.Host
		}
		if e.NodeID != "" && transientScope.MatchString(e.Unit) && pamEvidence(Evidence{Process: e.Command, Source: e.Source, Message: e.Message}) {
			key = e.Host + "|pam-login-release"
			session = e.Unit
			title = "PAM 로그인 세션 해제 권한 오류 · " + e.Host
		}
		env := ""
		if latency[pos] {
			if v := s.validation[e.Host+"|"+e.NodeID]; userManager.MatchString(e.Unit) && time.Now().Before(v.Until) &&
				containerUID.MatchString(e.Container) && v.Match(Evidence{EventID: e.ID, Time: e.Time, Process: e.Command, Source: e.Source, Container: e.Container}) == e.Container {
				env = "validation"
			}
			key += "|" + e.Container + "|http-latency"
			title = "HTTP 응답 지연 · 성공 응답 · " + e.Host + " · " + e.Unit
			if env == "validation" {
				title = "검증 환경 · " + title
			}
			e.Unit = ""
			e.Severity = "warning"
		}
		if v := s.validation[e.Host+"|"+e.NodeID]; userManager.MatchString(e.Unit) && time.Now().Before(v.Until) {
			if id := v.Match(Evidence{EventID: e.ID, Time: e.Time, Process: e.Command, Source: e.Source, Container: e.Container}); id != "" {
				env = "validation"
				key = validationKey(e.Host, v.Pod, id)
				title = validationTitle(e.Host, id)
				e.Unit = ""
			}
		}
		if env == "" && e.Unit == labManager && key == e.Host+"|"+e.Unit && e.Host == "www.terminal-lab.kr" {
			x := Evidence{EventID: e.ID, Time: e.Time, Message: e.Message, Source: e.Source, Severity: e.Severity, Process: e.Command, Container: e.Container}
			loki := x.Source == "loki:"+e.Host && x.Process == "" && x.Container == ""
			code := domainCode(x, loki, strings.TrimSpace(e.Message))
			if code != "" {
				follow := userKey(Incident{Host: e.Host}, code)
				if pos, exists := index[follow+"\x00"+e.NodeID]; exists {
					active := s.state.Incidents[pos]
					if userScope(active) && (loki || x.Source == active.UserSignalSource) {
						e.Unit, key = "", follow
					}
				}
			}
		}
		i, ok := index[key+"\x00"+e.NodeID]
		if !ok {
			scenario := ""
			if e.Source == "demo" && strings.HasPrefix(e.Host, "demo-") {
				scenario = demoScenarioForUnit(e.Unit)
			}
			s.state.Incidents = append(s.state.Incidents, Incident{Environment: env, NodeID: e.NodeID, ID: newID("inc-"), Key: key, Title: title, Host: e.Host, Unit: e.Unit, Status: "open", FirstSeen: e.Time, LastSeen: e.Time, Evidence: []Evidence{}, Demo: scenario != "", DemoScenario: scenario})
			i = len(s.state.Incidents) - 1
			index[key+"\x00"+e.NodeID] = i
			count++
		}
		v := &s.state.Incidents[i]
		v.AgentReview = nil
		if userScope(*v) {
			// 읽기 전용 검증을 마친 다른 원인은 같은 근거 집합일 때만 재사용한다.
			preserveUserChecks(v, e)
		} else {
			v.CauseChecks = nil
		}
		v.CauseCheckedAt = time.Time{}
		v.Evidence = append(v.Evidence, Evidence{SessionUnit: session, EventID: e.ID, Time: e.Time, Message: e.Message, Source: e.Source, Severity: e.Severity, Process: e.Command, Container: e.Container})
		seen[e.ID] = true
		if e.Time.After(v.LastSeen) {
			v.LastSeen = e.Time
		}
		if e.Time.Before(v.FirstSeen) {
			v.FirstSeen = e.Time
		}
	}
	count += s.separateTaskFailures()
	s.state.CorrelatedEventIDs = nil
	for _, e := range s.state.Events {
		if seen[e.ID] {
			s.state.CorrelatedEventIDs = append(s.state.CorrelatedEventIDs, e.ID)
		}
	}
	if err := s.compactEvidenceLocked(); err != nil {
		return count, err
	}
	return count, s.save()
}

func (s *Store) List() []Incident {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]Incident{}, s.state.Incidents...)
	levels := make(map[string]string, len(s.state.Events))
	for _, event := range s.state.Events {
		levels[event.ID] = event.Severity
	}
	for i := range out {
		out[i].Evidence = append([]Evidence{}, out[i].Evidence...)
		for j := range out[i].Evidence {
			if out[i].Evidence[j].Severity == "" {
				out[i].Evidence[j].Severity = levels[out[i].Evidence[j].EventID]
			}
		}
		displayObservedCause(&out[i])
		out[i].ResponseDecision = s.effectiveResponseDecision(out[i])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

func (s *Store) Nodes() []NodeStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	byHost := map[string]*NodeStatus{}
	for _, registered := range s.state.RegisteredNodes {
		byHost[registered.Host] = &NodeStatus{PreviousRegistration: !s.state.RemovedNodeTimes[registered.Host].IsZero(), NodeID: registered.ID, Host: registered.Host, Address: registered.Address, Registered: true, Status: "미수집"}
	}
	for _, e := range s.state.Events {
		if e.Host == "" || e.Host == "unknown" || s.state.RemovedNodes[e.Host] || !s.matchesNodeIDLocked(e.Host, e.NodeID) {
			continue
		}
		n, ok := byHost[e.Host]
		if !ok {
			n = &NodeStatus{Host: e.Host, Status: "정상"}
			byHost[e.Host] = n
		}
		n.Status = "정상"
		if e.Time.After(n.LastCollected) {
			n.LastCollected = e.Time
		}
		if e.Time.After(n.LastSeen) {
			n.LastSeen = e.Time
		}
	}
	seenInspection := map[string]bool{}
	currentStatusInspection := map[string]bool{}
	cutoff := time.Now().UTC().Add(-s.observationFreshnessLocked())
	for i := len(s.state.Inspections) - 1; i >= 0; i-- {
		check := s.state.Inspections[i]
		if s.state.RemovedNodes[check.Host] || !s.matchesNodeIDLocked(check.Host, check.NodeID) {
			continue
		}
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
		n.LastChecked = check.At
		n.StatusReason = check.Uncertainty
		switch check.Status {
		case "normal":
			n.Status = "정상"
			currentStatusInspection[check.Host] = true
		case "warning":
			n.Status = "주의"
			currentStatusInspection[check.Host] = true
		case "critical":
			n.Status = "장애"
			currentStatusInspection[check.Host] = true
		default:
			n.Status = "상태 미확인"
		}
	}
	for _, incident := range s.state.Incidents {
		if incident.Status == "resolved" {
			continue
		}
		if n, ok := byHost[incident.Host]; ok {
			n.ActiveIncidents++
			incident.ResponseDecision = s.effectiveResponseDecision(incident)
			scope, _ := IncidentScopeForNode(incident, *n, time.Now().UTC())
			if scope == "current" {
				n.CurrentIncidents++
			}
			if scope == "review" {
				n.ReviewIncidents++
			}
		}
	}
	out := make([]NodeStatus, 0, len(byHost))
	for _, n := range byHost {
		freshCutoff := time.Now().UTC().Add(-s.observationFreshnessLocked())
		n.CollectionState = "waiting"
		if !n.LastCollected.IsZero() {
			n.CollectionState = "fresh"
			if n.LastCollected.Before(freshCutoff) {
				n.CollectionState = "stale"
			}
		}
		if !seenInspection[n.Host] {
			n.Status = "상태 미확인"
			if n.LastCollected.IsZero() {
				n.Status = "미수집"
			}
			n.StatusReason = "현재 서비스·메트릭 점검 결과가 없습니다. 미해결 Incident는 별도 업무 기록입니다."
		}
		if n.LastChecked.Before(freshCutoff) && n.CollectionState == "stale" {
			n.Status = "수집 지연"
			n.StatusReason = "최근 수집과 상태 점검이 지연됐습니다."
		}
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
			displayObservedCause(&v)
			v.ResponseDecision = s.effectiveResponseDecision(v)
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
		if len(v.Evidence) == 0 && len(v.ClusterEvidence) == 0 {
			return Incident{}, errors.New("no evidence")
		}
		if v.Status == "resolved" {
			return Incident{}, errors.New("resolved incident cannot be re-diagnosed")
		}
		if isDemoIncident(*v) {
			switch demoScenarioForUnit(v.Unit) {
			case "critical":
				v.Diagnosis = "검증용 심각 장애 시나리오입니다. 메모리 고갈과 요청 중단은 모의 근거이며 실제 노드 상태가 아닙니다."
				v.ActionProposal = "영향 범위와 우선순위를 검토한 뒤 모의 복구·검증"
			case "runbook":
				v.Diagnosis = "검증용 런북 생성 시나리오입니다. 서비스 실패 근거는 모의 기록이며 실제 노드의 서비스 상태가 아닙니다."
				v.ActionProposal = "Ansible·OpenTofu·Shell 대응안을 검토한 뒤 모의 복구·검증"
			default:
				v.Diagnosis = "검증용 모의 일반 장애 시나리오입니다. 실제 노드의 서비스 상태를 뜻하지 않습니다."
				v.ActionProposal = "승인 후 모의 서비스 상태를 복구하고 정상 상태를 검증"
			}
		} else {
			v.Diagnosis = "장애 신호가 수집되었습니다. 현재 근거만으로 원인을 확정할 수 없습니다. 서비스 상태와 동일 시간대의 journal을 추가 확인하세요."
			v.ActionProposal = "관련 서비스 상태와 최근 journal을 읽기 전용으로 확인"
		}
		v.DiagnosisSource = "rules"
		v.AnalysisEvidenceCount = len(v.Evidence) + v.ArchivedEvidenceCount
		v.AnalysisAt = time.Now().UTC()
		v.AnalysisEvidenceAt = v.LastSeen
		v.AnalyzedClusterVersion = v.ClusterEvidenceVersion
		v.AnalysisRunAt = time.Time{}
		if len(v.RunbookRuns) > 0 {
			v.AnalysisRunAt = v.RunbookRuns[len(v.RunbookRuns)-1].At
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
		v.DiagnosisSource = "local_llm"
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
			if v.Status != "analyzed" && !(v.Status == "approved" && v.AutopilotApproved) {
				return errors.New("incident must be analyzed")
			}
			v.ApprovedBy = engineer
			v.AutopilotApproved = false
			v.AutopilotPolicyVersion = ""
			v.AutoApprovedFingerprint = ""
			v.AutoApprovedAt = nil
			v.AutoApprovedBy = ""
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
			if verified && v.SecurityRule != nil {
				return errors.New("보안 규칙은 재검사 확인 후 전용 지식 검증을 사용하세요")
			}
			if verified && (isDemoIncident(*v) || isLiveDemoIncident(*v)) {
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
	if demoScenarioForUnit(v.Unit) == "" || !strings.HasPrefix(v.Host, "demo-") {
		return false
	}
	for _, evidence := range v.Evidence {
		if evidence.Source == "demo" {
			return true
		}
	}
	return false
}

func isLiveDemoIncident(v Incident) bool {
	if v.Demo || strings.HasPrefix(v.Host, "demo-") || v.Unit != "kiki-demo-fault-agent.service" {
		return false
	}
	for _, evidence := range v.Evidence {
		if evidence.Source == "demo-live" {
			return true
		}
	}
	return false
}

// VerifyLiveDemo records a completed training run after the caller checks the remote unit state.
func (s *Store) VerifyLiveDemo(id, state string) error {
	if state != "inactive" && state != "unknown" && state != "active" {
		return errors.New("invalid verified unit state")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		if !isLiveDemoIncident(*v) || v.Status != "approved" || v.ApprovedBy == "" {
			return errors.New("승인된 실제 시험 Incident만 검증할 수 있습니다")
		}
		executed := false
		for _, run := range v.RunbookRuns {
			if run.Mode == "execute" && run.ExitCode == 0 && strings.HasPrefix(run.Runbook, "generated-") {
				executed = true
			}
		}
		if !executed {
			return errors.New("성공한 런북 실행 기록이 필요합니다")
		}
		now := time.Now().UTC()
		v.Feedback = append(v.Feedback, Feedback{At: now, Engineer: v.ApprovedBy, Resolution: "실습 전용 서비스 실패 상태 정리 및 SSH 재확인: " + state, Verified: true})
		v.VerifiedAt = &now
		v.Status = "resolved"
		return s.save()
	}
	return os.ErrNotExist
}

func demoScenarioForUnit(unit string) string {
	switch unit {
	case "incident-demo-fault.service", "incident-demo-normal.service":
		return "normal"
	case "incident-demo-critical.service":
		return "critical"
	case "incident-demo-runbook.service":
		return "runbook"
	default:
		return ""
	}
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
		if v.ID != id && v.Status == "resolved" && RAGKnowledgeIndex(v) >= 0 && (v.Unit == target.Unit && v.Unit != "" || v.Host == target.Host) {
			out = append(out, v)
		}
	}
	if len(out) > 5 {
		out = out[:5]
	}
	return out, nil
}

var monitorInfo = regexp.MustCompile("^(level=info ts=[0-9T:Z.+-]+ |time=[0-9T:Z.+-]+ level=INFO )")
var monitorAlert = regexp.MustCompile("(?i)\\b(error|err|failed|failure|fatal|critical|panic|denied|timeout|warning|warn|unhealthy|corrupt|unavailable)\\b")

func RoutineMonitorLog(source, msg, severity string) bool {
	msg = strings.TrimSpace(msg)
	return severity == "error" && strings.HasPrefix(source, "ssh-journal:") && (monitorInfo.MatchString(msg) || alloyReport.MatchString(msg)) && !strings.ContainsAny(msg, "\n\r") && !monitorAlert.MatchString(msg)
}

var alloyReport = regexp.MustCompile(`^ts=[0-9T:Z.+-]+ level=info msg="(usage report sent with success"|reporting Alloy stats" date=[0-9T:Z.+-]+)$`)
