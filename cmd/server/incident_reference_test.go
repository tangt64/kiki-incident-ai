package main

import (
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReferencedQuestionUsesExactIncidentAndPersistsLink(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"node-2", "node-20"} {
		line := `{"_HOSTNAME":"` + host + `","UNIT":"api.service","PRIORITY":"3","MESSAGE":"unique evidence ` + host + ` failed"}`
		if _, err := store.Ingest(strings.NewReader(line), "journal", host, 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Correlate(); err != nil {
		t.Fatal(err)
	}
	refs := store.SearchIncidents("", "node-2", 12)
	if len(refs) != 1 {
		t.Fatalf("refs=%+v", refs)
	}
	id := refs[0].ID
	if err := store.RecordRunbook(id, core.RunbookRun{At: time.Now(), Mode: "execute", Target: "node-2", Runbook: "test", ExitCode: 0, Output: "observed result"}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		data, _ := json.Marshal(body)
		context := string(data)
		for _, needed := range []string{id, "unique evidence node-2", "observed result", "복구 검증 기록 없음"} {
			if !strings.Contains(context, needed) {
				t.Errorf("missing %s", needed)
			}
		}
		if strings.Contains(context, "unique evidence node-20") {
			t.Error("other incident leaked into reference context")
		}
		w.Write([]byte(`{"choices":[{"message":{"content":"참조 장애의 실행은 성공했으나 복구 검증 기록이 없습니다."}}]}`))
	}))
	defer model.Close()
	llm, err := openLLMSettings(filepath.Join(t.TempDir(), "llm.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := llm.save(llmConfig{URL: model.URL + "/v1/chat/completions", Model: "test"}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAgentQuestionRoute(mux, store, llm)
	registerIncidentReferenceRoute(mux, store)
	for _, tc := range []struct {
		body string
		code int
	}{{`{"question":"실행 결과는?","incident_id":"` + id + `"}`, 200}, {`{"question":"무슨 장애?","incident_id":"missing"}`, 404}, {`{"question":"어때?","host":"node-20","incident_id":"` + id + `"}`, 400}} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/agent/question", strings.NewReader(tc.body)))
		if w.Code != tc.code {
			t.Fatalf("%d != %d: %s", w.Code, tc.code, w.Body.String())
		}
	}
	if calls != 1 {
		t.Fatalf("invalid references called LLM %d times", calls)
	}
	for _, m := range store.RecentAgentMessages(2) {
		if m.IncidentID != id || m.Host != "node-2" {
			t.Fatalf("missing stored reference %+v", m)
		}
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/incidents/search?q=api&host=node-2", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), id) || strings.Contains(w.Body.String(), "unique evidence") {
		t.Fatal("search response is not metadata-only")
	}
}
