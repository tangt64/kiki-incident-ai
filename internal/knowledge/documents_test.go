package knowledge

import (
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
)

func TestApprovedDocumentsAndSecrets(t *testing.T) {
	good := core.Incident{ID: "verified", Status: "resolved", Title: "저장소 점검", Host: "node", Unit: "disk.service", Diagnosis: "UNVERIFIED-DIAGNOSIS", Evidence: []core.Evidence{{Message: "RAW-LOG-SECRET"}}, Feedback: []core.Feedback{{Verified: true, Resolution: "old"}, {Verified: true, Resolution: "설정 변경 password=secret123 Authorization: Bearer sensitive123 postgresql://admin:dbsecret@db.internal/data"}, {Resolution: "PENDING"}}}
	demo := good
	demo.ID = "demo"
	demo.Demo = true
	pending := good
	pending.ID = "pending"
	pending.Status = "open"
	empty := good
	empty.ID = "unverified"
	empty.Feedback = nil
	docs := Documents([]core.Incident{good, demo, pending, empty})
	if len(docs) != 1 || docs[0].ID != "verified:2" {
		t.Fatalf("scope: %+v", docs)
	}
	for _, secret := range []string{"secret123", "sensitive123", "dbsecret", "UNVERIFIED-DIAGNOSIS", "RAW-LOG-SECRET", "PENDING"} {
		if strings.Contains(docs[0].Text, secret) {
			t.Fatal("secret or unverified text indexed", secret)
		}
	}
	if Redact("-----BEGIN OPENSSH PRIVATE KEY-----\nabc") != "[개인 키가 포함된 내용 제외]" {
		t.Fatal("private key leaked")
	}
}

func TestExcludedDocumentsAreNotTrainingOrSearchSources(t *testing.T) {
	v := core.Incident{ID: "kb", Status: "resolved", Feedback: []core.Feedback{{Verified: true, Resolution: "verified"}}, KnowledgeControl: &core.KnowledgeControl{Excluded: true}}
	if len(Documents([]core.Incident{v})) != 0 {
		t.Fatal("excluded source eligible")
	}
	if core.VerifiedKnowledgeIndex(v) != 0 {
		t.Fatal("verification history lost")
	}
}
func TestUnicodeChunksAndProfileIsolation(t *testing.T) {
	d := Document{ID: "case:1", Text: strings.Repeat("한글해결과정", 70)}
	a := chunks(d, "model-a")
	b := chunks(d, "model-b")
	if len(a) < 2 || a[0].ID == b[0].ID {
		t.Fatal("model profile collision")
	}
	combined := a[0].Text
	for _, c := range a[1:] {
		combined += string([]rune(c.Text)[24:])
	}
	if combined != d.Text {
		t.Fatal("Unicode chunk content lost")
	}
	changed := d
	changed.Host = "changed"
	if a[0].ID == chunks(changed, "model-a")[0].ID {
		t.Fatal("changed source not invalidated")
	}
}
