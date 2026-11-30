package core

import (
	"fmt"
	"path/filepath"
	"testing"
)

func TestQuestionHistorySurvivesAutomaticTrafficAndRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "incidents.json")
	s, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"user", "assistant"} {
		if _, err := s.AddAgentMessage(AgentMessage{Role: role, Host: "node", Text: role}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 310; i++ {
		if _, err := s.AddAgentMessage(AgentMessage{Role: "observer", Text: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, store := range []*Store{s} {
		if got := store.RecentQuestionMessages(100, "node"); len(got) != 2 {
			t.Fatalf("conversation evicted: %d", len(got))
		}
		if len(store.RecentQuestionMessages(100, "other")) != 0 {
			t.Fatal("host isolation lost")
		}
	}
	restored, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.RecentQuestionMessages(100, "node")) != 2 {
		t.Fatal("conversation lost after restart")
	}
}

func TestAgentMessageRetentionBounds(t *testing.T) {
	var messages []AgentMessage
	for i := 0; i < 800; i++ {
		role := "observer"
		if i%2 == 0 {
			role = "user"
		}
		messages = append(messages, AgentMessage{ID: fmt.Sprint(i), Role: role})
	}
	kept := retainAgentMessages(messages)
	if len(kept) != 300 {
		t.Fatal(len(kept))
	}
	q := 0
	for i, m := range kept {
		if m.Role == "user" {
			q++
		}
		if i > 0 && mustMessageNumber(t, kept[i-1].ID) >= mustMessageNumber(t, m.ID) {
			t.Fatal("chronology changed")
		}
	}
	if q != 100 {
		t.Fatal(q)
	}
}

func mustMessageNumber(t *testing.T, id string) int {
	t.Helper()
	var n int
	if _, e := fmt.Sscan(id, &n); e != nil {
		t.Fatal(e)
	}
	return n
}
