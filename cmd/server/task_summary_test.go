package main

import (
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTaskSummaryPagingExcludesBodies(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	incident := core.Incident{ID: "i", Host: "n", Unit: "x.service", Demo: true}
	data, _ := json.Marshal(map[string]any{"incidents": []core.Incident{incident}})
	path := filepath.Join(t.TempDir(), "populated.json")
	if e := os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
	store, _ = core.Open(path)
	for i := 0; i < 65; i++ {
		_, e := store.SaveGeneratedTask(core.GeneratedTask{IncidentID: "i", Host: "n", Unit: "x.service", Engine: "shell", Code: strings.Repeat("large code", 1000), Fingerprint: fmt.Sprint(i)})
		if e != nil {
			t.Fatal(e)
		}
	}
	service := newRunbookService(store)
	mux := http.NewServeMux()
	service.registerGeneratedTasks(mux, "root")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/tasks?view=summary&offset=50&limit=50&kind=demo", nil))
	var result struct {
		Items []taskView `json:"items"`
		Total int        `json:"total"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &result); e != nil {
		t.Fatal(e)
	}
	if result.Total != 65 || len(result.Items) != 15 {
		t.Fatal("task pagination incorrect")
	}
	for _, v := range result.Items {
		if v.Code != "" || len(v.Messages) != 0 || v.Kind != "demo" {
			t.Fatal("large task bodies leaked")
		}
	}
}
func TestTaskOutcomeSeparatesCommandAndRecovery(t *testing.T) {
	for _, tc := range []struct {
		activity     string
		verification *core.TaskVerification
		want         string
	}{{"idle", nil, "executed"}, {"verifying", nil, "verifying"}, {"idle", &core.TaskVerification{Recovered: false}, "verification_failed"}, {"idle", &core.TaskVerification{Recovered: true}, "recovered"}, {"interrupted", nil, "interrupted"}} {
		v := taskView{Status: "completed", GeneratedTask: core.GeneratedTask{Activity: tc.activity, Verification: tc.verification}}
		decorateTaskView(&v)
		if v.Outcome != tc.want {
			t.Fatalf("got %s want %s", v.Outcome, tc.want)
		}
	}
}
