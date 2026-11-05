package core

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func securityScanFixture(n int, result string) SecurityScan {
	return SecurityScan{ID: fmt.Sprintf("scan-%024x", n), NodeID: "linux-12.local", Tool: "openscap", Status: "completed", Profile: "xccdf_org.kiki_profile_test", ContentDigest: strings.Repeat("a", 64), PolicyDigest: strings.Repeat("b", 64), ResultDigest: strings.Repeat("c", 64), CompletedAt: time.Now().UTC().Add(time.Duration(n) * time.Millisecond), ExitCode: 2, Findings: []SecurityFinding{{ID: "xccdf_org.kiki_rule_marker", Title: "보안 기준 파일", Result: result, Severity: "medium", Recommendation: "기준 파일 상태 확인"}}}
}
func TestSecurityInspectionFailRecheckAndKnowledgeBoundary(t *testing.T) {
	s, e := Open(t.TempDir() + "/state.json")
	if e != nil {
		t.Fatal(e)
	}
	node, e := s.RegisterNode("linux-12.local", "")
	if e != nil {
		t.Fatal(e)
	}
	collect := func(n int, result string) []string {
		t.Helper()
		scan := securityScanFixture(n, result)
		if e := s.BindSecurityScan(scan.ID, scan.NodeID, node.ID); e != nil {
			t.Fatal(e)
		}
		ids, e := s.CollectSecurityScan(scan)
		if e != nil {
			t.Fatal(e)
		}
		return ids
	}
	ids := collect(1, "fail")
	if len(ids) != 1 {
		t.Fatal(ids)
	}
	id := ids[0]
	again, e := s.CollectSecurityScan(securityScanFixture(1, "fail"))
	if e != nil || len(again) != 1 || len(s.List()) != 1 {
		t.Fatal("scan replay duplicated incident", e)
	}
	if e = s.Learn(id, "admin", "claim fixed", true); e == nil {
		t.Fatal("generic feedback bypassed rescan")
	}
	if e = s.VerifySecurityKnowledge(id, securityScanFixture(1, "fail").ID, "claim fixed", "admin"); e == nil {
		t.Fatal("failed rule indexed")
	}
	collect(2, "error")
	v, _ := s.Get(id)
	if v.Status == "resolved" {
		t.Fatal("error was treated as pass")
	}
	collect(3, "pass")
	v, _ = s.Get(id)
	if v.Status != "resolved" || RAGKnowledgeIndex(v) >= 0 {
		t.Fatal("rescan must resolve without auto-verifying knowledge")
	}
	if e = s.VerifySecurityKnowledge(id, securityScanFixture(3, "pass").ID, "실제 기준 파일 수정 후 같은 프로파일 재검사 통과", "admin"); e != nil {
		t.Fatal(e)
	}
	v, _ = s.Get(id)
	if RAGKnowledgeIndex(v) < 0 {
		t.Fatal("verified resolution not RAG eligible")
	}
	collect(4, "fail")
	v, _ = s.Get(id)
	if v.Status != "open" || RAGKnowledgeIndex(v) >= 0 {
		t.Fatal("regression retained verified knowledge")
	}
}
func TestSecurityInspectionRejectsStaleUnboundAndRecreatedNodes(t *testing.T) {
	s, _ := Open(t.TempDir() + "/state.json")
	node, _ := s.RegisterNode("linux-12.local", "")
	scan := securityScanFixture(1, "fail")
	if _, e := s.CollectSecurityScan(scan); e == nil {
		t.Fatal("unbound scan accepted")
	}
	if e := s.BindSecurityScan(scan.ID, scan.NodeID, node.ID); e != nil {
		t.Fatal(e)
	}
	scan.CompletedAt = time.Now().Add(-25 * time.Hour)
	if _, e := s.CollectSecurityScan(scan); e == nil {
		t.Fatal("stale scan accepted")
	}
	scan = securityScanFixture(1, "fail")
	if e := s.RemoveNode(scan.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RegisterNode(scan.NodeID, ""); e != nil {
		t.Fatal(e)
	}
	if _, e := s.CollectSecurityScan(scan); e == nil {
		t.Fatal("deleted node's scan adopted by recreated node")
	}
}
func TestSecurityInspectionPolicyChangeAndRestart(t *testing.T) {
	file := t.TempDir() + "/state.json"
	s, _ := Open(file)
	node, _ := s.RegisterNode("linux-12.local", "")
	a := securityScanFixture(1, "fail")
	_ = s.BindSecurityScan(a.ID, a.NodeID, node.ID)
	ids, e := s.CollectSecurityScan(a)
	if e != nil {
		t.Fatal(e)
	}
	b := securityScanFixture(2, "pass")
	b.PolicyDigest = strings.Repeat("d", 64)
	_ = s.BindSecurityScan(b.ID, b.NodeID, node.ID)
	restored, e := Open(file)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = restored.CollectSecurityScan(b); e != nil {
		t.Fatal(e)
	}
	v, _ := restored.Get(ids[0])
	if v.Status == "resolved" {
		t.Fatal("different OVAL/content policy cleared failure")
	}
}
