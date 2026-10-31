package core

import (
	"errors"
	"testing"
)

func TestRAGControlPreservesHistoryAndRejectsLostUpdates(t *testing.T) {
	s, e := Open(t.TempDir() + "/state.json")
	if e != nil {
		t.Fatal(e)
	}
	s.state.Incidents = []Incident{{ID: "target", Host: "node"}, {ID: "kb", Host: "node", Status: "resolved", Feedback: []Feedback{{Engineer: "original", Resolution: "original", Verified: true}}}}
	if e = s.UpdateKnowledge("kb", 1, 0, "admin", &KnowledgeControl{Excluded: true, Reason: "recheck"}, "", false); e != nil {
		t.Fatal(e)
	}
	row, _ := s.Get("kb")
	if RAGKnowledgeIndex(row) != -1 || VerifiedKnowledgeIndex(row) != 0 || row.Feedback[0].Resolution != "original" {
		t.Fatal("history or exclusion incorrect")
	}
	related, _ := s.Retrieve("target")
	if len(related) != 0 {
		t.Fatal("excluded knowledge retrieved")
	}
	if e = s.UpdateKnowledge("kb", 1, 0, "stale", nil, "changed", true); !errors.Is(e, ErrKnowledgeConflict) {
		t.Fatal("lost update", e)
	}
	if e = s.UpdateKnowledge("kb", 1, 1, "admin", nil, "new version", true); e != nil {
		t.Fatal(e)
	}
	row, _ = s.Get("kb")
	if RAGKnowledgeIndex(row) != -1 || len(row.Feedback) != 2 || row.Status != "resolved" {
		t.Fatal("new revision bypassed exclusion")
	}
	reopened, e := Open(s.path)
	if e != nil {
		t.Fatal(e)
	}
	row, _ = reopened.Get("kb")
	if row.KnowledgeControl.UpdatedBy != "admin" || row.KnowledgeControl.Revision != 1 {
		t.Fatal("control not persisted")
	}
	if e = reopened.UpdateKnowledge("kb", 2, 1, "admin", &KnowledgeControl{Reason: "approved"}, "", false); e != nil {
		t.Fatal(e)
	}
	row, _ = reopened.Get("kb")
	if RAGKnowledgeIndex(row) != 1 {
		t.Fatal("latest verified version not restored")
	}
	if e = reopened.UpdateKnowledge("kb", 2, 2, "admin", nil, "draft", false); e != nil {
		t.Fatal(e)
	}
	row, _ = reopened.Get("kb")
	if RAGKnowledgeIndex(row) != 1 {
		t.Fatal("draft hid existing verified version")
	}
}
func TestKnowledgeAdminCannotResolveOpenIncidentOrVerifyDemo(t *testing.T) {
	s, _ := Open(t.TempDir() + "/state.json")
	s.state.Incidents = []Incident{{ID: "open", Status: "open", Feedback: []Feedback{{Resolution: "pending"}}}, {ID: "demo", Status: "resolved", Demo: true, Feedback: []Feedback{{Resolution: "demo"}}}}
	for _, id := range []string{"open", "demo"} {
		if e := s.UpdateKnowledge(id, 1, 0, "admin", nil, "verified", true); e == nil {
			t.Fatal("ineligible case verified", id)
		}
		row, _ := s.Get(id)
		if len(row.Feedback) != 1 {
			t.Fatal("failed request mutated case")
		}
	}
}
