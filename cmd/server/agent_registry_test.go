package main

import (
	"context"
	"encoding/json"
	"errors"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestCustomAgentPersistenceAndRoleLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agents.json")
	a, err := openAgentRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := a.put("", agentDefinition{Name: "네트워크 분석", Instruction: "네트워크 근거를 평가하세요", Enabled: true, Kind: "execution", Builtin: true})
	if err != nil {
		t.Fatal(err)
	}
	if spec.Kind != "analysis" || spec.Builtin {
		t.Fatal("custom agent gained execution privilege")
	}
	reopened, err := openAgentRegistry(path)
	if err != nil || len(reopened.custom()) != 1 {
		t.Fatal("agent did not persist")
	}
	if _, err = a.put("executor", spec); err == nil {
		t.Fatal("builtin overwritten")
	}
	if _, err = a.put("", agentDefinition{Name: "실행 에이전트", Instruction: "replace"}); err == nil {
		t.Fatal("builtin name reused")
	}
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	runtime := &executionAgentRuntime{store: store}
	mux := http.NewServeMux()
	a.register(mux, "admin", runtime)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/agents", strings.NewReader(`{"name":"x","instruction":"x"}`)))
	if w.Code != 403 {
		t.Fatal("unauthorized agent creation")
	}
	if err = a.remove(spec.ID); err != nil || len(a.custom()) != 0 {
		t.Fatal("agent removal failed")
	}
}
func TestExecutionAgentReportsActualTarget(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	runtime := &executionAgentRuntime{store: store}
	incident := core.Incident{ID: "inc-test", Host: "registered-node"}
	finish, err := runtime.begin(incident, "192.0.2.23", 2222, "shell", "execute")
	if err != nil {
		t.Fatal(err)
	}
	if got := runtime.snapshot(); len(got) != 1 || got[0].State != "running" || got[0].Address != "192.0.2.23" || got[0].Port != 2222 {
		t.Fatalf("runtime: %+v", got)
	}
	finish(errors.New("remote failure"))
	if runtime.snapshot()[0].State != "failed" {
		t.Fatal("failed execution presented as success")
	}
	messages := store.RecentAgentMessages(10)
	if len(messages) != 2 || messages[0].Role != "executor" || messages[1].Execution.State != "failed" {
		t.Fatalf("messages: %+v", messages)
	}
	data, _ := json.Marshal(messages)
	if !strings.Contains(string(data), "192.0.2.23") {
		t.Fatal("target missing from collaboration")
	}
}
func TestCustomAgentUsesLLMDiscussion(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	registry, _ := openAgentRegistry(filepath.Join(t.TempDir(), "agents.json"))
	spec, _ := registry.put("", agentDefinition{Name: "추가 검토", Instruction: "제안의 위험을 평가하세요", Enabled: true})
	calls := 0
	c := &conversationCoordinator{analysisQueue: testAnalysisQueue(t, store), store: store, agents: registry, respond: func(_ context.Context, role, facts, prior string) (string, error) {
		calls++
		if role == spec.ID && !strings.Contains(prior, spec.Instruction) {
			t.Fatal("custom role missing from prompt")
		}
		return role + " 실제 의견", nil
	}}
	if !c.discuss(context.Background(), "round-test", nil, core.Incident{}, remediationPlan{}, nil) {
		t.Fatal("discussion failed")
	}
	waitAnalysis(t, c.analysisQueue)
	if calls != 4 {
		t.Fatalf("LLM calls %d", calls)
	}
	found := false
	for _, m := range store.RecentAgentMessages(10) {
		if m.Role == spec.ID && m.AgentName == spec.Name && m.Source == "llm" {
			found = true
		}
	}
	if !found {
		t.Fatal("custom opinion not recorded")
	}
	c.discuss(context.Background(), "same-context", nil, core.Incident{}, remediationPlan{}, nil)
	waitAnalysis(t, c.analysisQueue)
	if calls != 4 {
		t.Fatal("unchanged context repeated")
	}
}

func TestExecutionAgentRestartMarksUnfinishedRun(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	a := newExecutionAgentRuntime(store)
	_, err := a.begin(core.Incident{Host: "lab"}, "192.0.2.10", 22, "ansible", "execute")
	if err != nil {
		t.Fatal(err)
	}
	restored := newExecutionAgentRuntime(store)
	if len(restored.snapshot()) != 1 || restored.snapshot()[0].State != "interrupted" {
		t.Fatal("unfinished run presented as still active after restart")
	}
	last := store.RecentAgentMessages(1)[0]
	if last.Execution == nil || last.Execution.State != "interrupted" {
		t.Fatal("interruption not persisted in collaboration")
	}
}
