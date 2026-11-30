package main

import (
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestQuestionFeedKeepsConversationBeyondMonitoringWindow(t *testing.T) {
	s, e := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if e != nil {
		t.Fatal(e)
	}
	for _, role := range []string{"user", "assistant"} {
		if _, e = s.AddAgentMessage(core.AgentMessage{Role: role, Host: "node", Text: role}); e != nil {
			t.Fatal(e)
		}
	}
	for i := 0; i < 75; i++ {
		if _, e = s.AddAgentMessage(core.AgentMessage{Role: "observer", Host: "node", Text: fmt.Sprint(i)}); e != nil {
			t.Fatal(e)
		}
	}
	mux := http.NewServeMux()
	registerAgentFeed(mux, s, func() any { return map[string]any{} })
	read := func(query string) map[string]json.RawMessage {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/agent/feed?"+query, nil))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		var v map[string]json.RawMessage
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		return v
	}
	v := read("host=node&view=questions")
	var messages []core.AgentMessage
	_ = json.Unmarshal(v["messages"], &messages)
	if len(messages) != 2 || messages[0].Role != "user" || messages[1].Role != "assistant" {
		t.Fatalf("lost conversation: %+v", messages)
	}
	v = read("host=node&view=questions&after=" + messages[0].ID)
	_ = json.Unmarshal(v["messages"], &messages)
	if len(messages) != 1 || messages[0].Role != "assistant" {
		t.Fatal("question cursor broken")
	}
	v = read("host=other&view=questions")
	_ = json.Unmarshal(v["messages"], &messages)
	if len(messages) != 0 {
		t.Fatal("host scope lost")
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/agent/feed?view=invalid", nil))
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
}
