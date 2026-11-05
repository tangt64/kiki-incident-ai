package knowledge

import (
	"fmt"
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestSecurityRescanFeedsOnlyReviewedPassingKnowledge(t *testing.T) {
	s, e := core.Open(t.TempDir() + "/state.json")
	if e != nil {
		t.Fatal(e)
	}
	node, e := s.RegisterNode("kb-node-12", "")
	if e != nil {
		t.Fatal(e)
	}
	makeScan := func(n int, outcome string) core.SecurityScan {
		return core.SecurityScan{ID: fmt.Sprintf("scan-%024x", n), NodeID: node.Host, Tool: "openscap", Status: "completed", Profile: "xccdf_org.kiki_profile_test", ContentDigest: strings.Repeat("a", 64), PolicyDigest: strings.Repeat("b", 64), ResultDigest: strings.Repeat("c", 64), CompletedAt: time.Now().UTC().Add(time.Duration(n) * time.Millisecond), ExitCode: 2, Findings: []core.SecurityFinding{{ID: "xccdf_org.kiki_rule_test", Title: "검사", Result: outcome}}}
	}
	collect := func(n int, outcome string) []string {
		t.Helper()
		scan := makeScan(n, outcome)
		if e := s.BindSecurityScan(scan.ID, node.Host, node.ID); e != nil {
			t.Fatal(e)
		}
		ids, e := s.CollectSecurityScan(scan)
		if e != nil {
			t.Fatal(e)
		}
		return ids
	}
	ids := collect(1, "fail")
	if len(Documents(s.List())) != 0 {
		t.Fatal("raw failure indexed")
	}
	collect(2, "pass")
	if len(Documents(s.List())) != 0 {
		t.Fatal("unreviewed pass indexed")
	}
	if e = s.VerifySecurityKnowledge(ids[0], makeScan(2, "pass").ID, "검사 근거와 실제 조치 후 통과를 검토했다", "engineer"); e != nil {
		t.Fatal(e)
	}
	docs := Documents(s.List())
	if len(docs) != 1 || docs[0].IncidentID != ids[0] {
		t.Fatal("verified security resolution missing from shared RAG document source")
	}
	collect(3, "fail")
	if len(Documents(s.List())) != 0 {
		t.Fatal("regressed knowledge remained eligible")
	}
}
