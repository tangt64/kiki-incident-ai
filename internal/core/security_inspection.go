package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

type SecurityRuleState struct {
	RuleID          string `json:"rule_id"`
	Profile         string `json:"profile"`
	ContentDigest   string `json:"content_digest"`
	PolicyDigest    string `json:"policy_digest"`
	LastScanID      string `json:"last_scan_id"`
	LastResult      string `json:"last_result"`
	HadFailure      bool   `json:"had_failure"`
	KnowledgeScanID string `json:"knowledge_scan_id,omitempty"`
}
type SecurityFinding struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Result         string `json:"result"`
	Severity       string `json:"severity"`
	Description    string `json:"description"`
	Rationale      string `json:"rationale"`
	Recommendation string `json:"recommendation"`
	Evidence       string `json:"evidence"`
}
type SecurityScan struct {
	ID            string            `json:"id"`
	NodeID        string            `json:"nodeId"`
	Tool          string            `json:"tool"`
	Status        string            `json:"status"`
	Profile       string            `json:"profile"`
	ContentDigest string            `json:"contentDigest"`
	PolicyDigest  string            `json:"policyDigest"`
	ResultDigest  string            `json:"resultDigest"`
	CompletedAt   time.Time         `json:"completedAt"`
	ExitCode      int               `json:"exitCode"`
	Findings      []SecurityFinding `json:"findings"`
}
type SecurityScanBinding struct {
	Host        string   `json:"host"`
	NodeID      string   `json:"node_id"`
	Collected   bool     `json:"collected"`
	IncidentIDs []string `json:"incident_ids,omitempty"`
}

var securityScanID = regexp.MustCompile(`^scan-[a-f0-9]{24}$`)
var securityDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var securityRuleID = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,300}$`)

func (s *Store) SecurityScanRecord(id string) (SecurityScanBinding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.state.SecurityScanBindings[id]
	b.IncidentIDs = append([]string{}, b.IncidentIDs...)
	return b, ok
}

func (s *Store) SecurityNodeIdentity(host string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nodeIDLocked(host)
	return id, id != "" && !s.state.RemovedNodes[host]
}
func (s *Store) BindSecurityScan(id, host, nodeID string) error {
	if !securityScanID.MatchString(id) {
		return errors.New("invalid scan ID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if nodeID == "" || s.nodeIDLocked(host) != nodeID || s.state.RemovedNodes[host] {
		return errors.New("node registration changed")
	}
	if len(s.state.SecurityScanBindings) >= 2000 {
		return errors.New("security scan history limit")
	}
	if _, exists := s.state.SecurityScanBindings[id]; exists {
		return errors.New("scan already bound")
	}
	if s.state.SecurityScanBindings == nil {
		s.state.SecurityScanBindings = map[string]SecurityScanBinding{}
	}
	s.state.SecurityScanBindings[id] = SecurityScanBinding{Host: host, NodeID: nodeID}
	if err := s.save(); err != nil {
		delete(s.state.SecurityScanBindings, id)
		return err
	}
	return nil
}
func (s *Store) CollectSecurityScan(scan SecurityScan) ([]string, error) {
	now := time.Now().UTC()
	if !securityScanID.MatchString(scan.ID) || scan.Tool != "openscap" || scan.Status != "completed" || (scan.ExitCode != 0 && scan.ExitCode != 2) || !securityDigest.MatchString(scan.ContentDigest) || !securityDigest.MatchString(scan.ResultDigest) || !securityRuleID.MatchString(scan.Profile) || scan.CompletedAt.IsZero() || scan.CompletedAt.After(now.Add(5*time.Minute)) || now.Sub(scan.CompletedAt) > 24*time.Hour || len(scan.Findings) == 0 || len(scan.Findings) > 5000 {
		return nil, errors.New("incomplete or stale OpenSCAP scan")
	}
	seen := map[string]bool{}
	for _, f := range scan.Findings {
		if !securityRuleID.MatchString(f.ID) || seen[f.ID] || len(f.Title) > 4000 || len(f.Evidence) > 16000 || len(f.Description) > 16000 || len(f.Rationale) > 16000 || len(f.Recommendation) > 16000 {
			return nil, errors.New("invalid security rule")
		}
		seen[f.ID] = true
		switch f.Result {
		case "pass", "fail", "error", "unknown", "notchecked", "notapplicable", "notselected":
		default:
			return nil, errors.New("unknown security result")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	binding, ok := s.state.SecurityScanBindings[scan.ID]
	if !ok || binding.Host != scan.NodeID || s.nodeIDLocked(binding.Host) != binding.NodeID || s.state.RemovedNodes[binding.Host] {
		return nil, errors.New("scan is not bound to current registered node")
	}
	if binding.Collected {
		return append([]string{}, binding.IncidentIDs...), nil
	}
	old := s.state.Incidents
	updated := append([]Incident{}, old...)
	ids := []string{}
	for _, f := range scan.Findings {
		if !securityDigest.MatchString(scan.PolicyDigest) {
			return nil, errors.New("policy resource digest required")
		}
		keyData := sha256.Sum256([]byte(scan.Profile + "\n" + scan.PolicyDigest + "\n" + f.ID))
		key := binding.Host + "|openscap|" + hex.EncodeToString(keyData[:])
		index := -1
		for i, v := range updated {
			if v.Key == key && v.NodeID == binding.NodeID {
				index = i
				break
			}
		}
		if index < 0 && f.Result != "fail" {
			continue
		}
		if index < 0 {
			updated = append(updated, Incident{ID: newID("inc-"), NodeID: binding.NodeID, Host: binding.Host, Unit: "openscap:" + f.ID, Key: key, Title: "OpenSCAP 규칙 실패: " + f.Title, Status: "open", FirstSeen: scan.CompletedAt})
			index = len(updated) - 1
		}
		v := &updated[index]
		if v.LastSeen.After(scan.CompletedAt) {
			return nil, errors.New("older scan cannot overwrite newer observation")
		}
		state := SecurityRuleState{RuleID: f.ID, Profile: scan.Profile, ContentDigest: scan.ContentDigest, PolicyDigest: scan.PolicyDigest, LastScanID: scan.ID, LastResult: f.Result, HadFailure: true}
		v.SecurityRule = &state
		v.LastSeen = scan.CompletedAt
		if f.Result == "pass" {
			v.Status = "resolved"
			at := scan.CompletedAt
			v.VerifiedAt = &at
		} else {
			v.Status = "open"
			v.VerifiedAt = nil
		}
		evidence := Evidence{EventID: scan.ID, Time: scan.CompletedAt, Source: "openscap", Severity: "warning", Message: fmt.Sprintf("rule=%s result=%s profile=%s content_sha256=%s evidence=%s recommendation=%s", f.ID, f.Result, scan.Profile, scan.ContentDigest, f.Evidence, f.Recommendation)}
		v.Evidence = append(append([]Evidence{}, v.Evidence...), evidence)
		if len(v.Evidence) > 100 {
			v.Evidence = v.Evidence[len(v.Evidence)-100:]
		}
		ids = append(ids, v.ID)
	}
	s.state.Incidents = updated
	previous := binding
	binding.Collected = true
	binding.IncidentIDs = ids
	s.state.SecurityScanBindings[scan.ID] = binding
	if err := s.save(); err != nil {
		s.state.Incidents = old
		s.state.SecurityScanBindings[scan.ID] = previous
		return nil, err
	}
	return ids, nil
}
func (s *Store) VerifySecurityKnowledge(id, scanID, resolution, actor string) error {
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(resolution) == "" || len([]rune(resolution)) > 12000 {
		return errors.New("검증 주체와 1..12000자의 해결 내용이 필요합니다")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Incidents {
		v := &s.state.Incidents[i]
		if v.ID != id {
			continue
		}
		rule := v.SecurityRule
		binding, ok := s.state.SecurityScanBindings[scanID]
		if rule == nil || !ok || !binding.Collected || binding.NodeID != v.NodeID || s.nodeIDLocked(v.Host) != v.NodeID || s.state.RemovedNodes[v.Host] || v.Status != "resolved" || rule.LastResult != "pass" || rule.LastScanID != scanID || !rule.HadFailure || time.Since(v.LastSeen) > 24*time.Hour {
			return errors.New("현재 등록 노드의 최근 재검사 pass가 필요합니다")
		}
		if len(v.Feedback) >= 1000 {
			return errors.New("knowledge version limit")
		}
		previous := *v
		copyRule := *rule
		copyRule.KnowledgeScanID = scanID
		v.SecurityRule = &copyRule
		v.Feedback = append(append([]Feedback{}, v.Feedback...), Feedback{At: time.Now().UTC(), Engineer: actor, Resolution: strings.TrimSpace(resolution), Verified: true})
		if err := s.save(); err != nil {
			*v = previous
			return err
		}
		return nil
	}
	return os.ErrNotExist
}
