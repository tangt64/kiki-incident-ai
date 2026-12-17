package main

import (
	"kiki-incident-ai/internal/core"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidationSplit(t *testing.T) {
	v := core.ValidationScope{Pod: strings.Repeat("a", 64), IDs: []string{strings.Repeat("b", 64)}}
	e := core.Evidence{EventID: "one", Time: time.Now(), Source: "ssh-journal:n", Process: "conmon", Container: v.IDs[0], Message: "status: 503,", Severity: "error"}
	other := e
	other.Container = strings.Repeat("c", 64)
	other.EventID = "two"
	i := core.Incident{Host: "n", NodeID: "id", Key: "n|user@1.service", Unit: "user@1.service", Evidence: []core.Evidence{e, other}}
	s, err := core.Open(filepath.Join(t.TempDir(), "db.json"))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		view, err := s.SplitValidation(i, v)
		if err != nil || len(view.Evidence) != 1 || proofCovers(view) || len(s.List()) != 1 || len(s.List()[0].Evidence) != 1 || s.List()[0].Environment != "validation" {
			t.Fatal(err, view)
		}
	}
}
