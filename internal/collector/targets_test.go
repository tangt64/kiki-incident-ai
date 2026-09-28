package collector

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadTargets(t *testing.T) {
	file := filepath.Join(t.TempDir(), "targets.json")
	data := `[
      {"id":"node01","name":"운영 서버 1","url":"https://192.0.2.10:19531","host":"node01"},
      {"id":"lab","url":"http://127.0.0.1:19531"}
    ]`
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	targets, err := LoadTargets(file, "")
	if err != nil || len(targets) != 2 || targets[0].Host != "node01" || targets[1].Name != "lab" {
		t.Fatalf("targets: %+v, %v", targets, err)
	}
}

func TestLoadTargetsRejectsUnapprovedRemoteHTTP(t *testing.T) {
	file := filepath.Join(t.TempDir(), "targets.json")
	if err := os.WriteFile(file, []byte(`[{"id":"node01","url":"http://192.0.2.10:19531"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTargets(file, ""); err == nil {
		t.Fatal("remote HTTP should require explicit opt-in")
	}
	if err := os.WriteFile(file, []byte(`[{"id":"node01","url":"http://192.0.2.10:19531","allow_http":true}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if targets, err := LoadTargets(file, ""); err != nil || len(targets) != 1 {
		t.Fatalf("explicit lab HTTP: %+v, %v", targets, err)
	}
}

func TestLoadTargetsRejectsDuplicateID(t *testing.T) {
	file := filepath.Join(t.TempDir(), "targets.json")
	if err := os.WriteFile(file, []byte(`[{"id":"same","url":"https://192.0.2.10:19531"},{"id":"same","url":"https://192.0.2.11:19531"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTargets(file, ""); err == nil {
		t.Fatal("duplicate target ID should be rejected")
	}
}
