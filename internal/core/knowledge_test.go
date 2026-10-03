package core

import "testing"

func TestKnowledgeRetrievalExcludesPendingAndTraining(t *testing.T) {
	s, err := Open(t.TempDir() + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	s.state.Incidents = []Incident{
		{ID: "target", Host: "node", Unit: "svc.service"},
		{ID: "unverified", Host: "node", Status: "resolved", Feedback: []Feedback{{Resolution: "unconfirmed"}}},
		{ID: "training", Host: "node", Unit: "svc.service", Status: "resolved", Demo: true, Feedback: []Feedback{{Resolution: "demo", Verified: true}}},
		{ID: "verified", Host: "other", Unit: "svc.service", Status: "resolved", Feedback: []Feedback{{Resolution: "old", Verified: true}, {Resolution: "new", Verified: true}, {Resolution: "pending"}}},
	}
	related, err := s.Retrieve("target")
	if err != nil || len(related) != 1 || related[0].ID != "verified" {
		t.Fatal("invalid RAG scope", related, err)
	}
	refs := KnowledgeReferences(s.state.Incidents[0], related)
	if len(refs) != 1 || refs[0].ID != "verified:2" || refs[0].Caution == "" {
		t.Fatal("version or applicability missing", refs)
	}
	if _, err := s.SetKnowledgeReferences("target", refs); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(s.path)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := reopened.Get("target")
	if !ok || len(v.KnowledgeReferences) != 1 || v.KnowledgeReferences[0].ID != "verified:2" {
		t.Fatal("RAG references not persisted")
	}
}
