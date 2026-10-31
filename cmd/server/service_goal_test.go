package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

func TestGoalPlanLocalProtocolApprovalDryRunAndRecovery(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	f.p.Goal = &core.ServiceGoal{ID: "restore", Objective: "Restore HTTP health", SuccessConditions: []string{"runtime_normal", "functional_passed"}, AllowedActions: []string{"start"}}
	var err error
	f.p, err = f.o.store.SaveServiceProfile(f.p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err = f.o.inspect(context.Background(), f.p.ID); err != nil {
			t.Fatal(err)
		}
	}
	o := f.o.store.ServiceRecoveryView(f.p.ID).Observation
	started, release := make(chan struct{}), make(chan struct{})
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Error(r.URL.Path)
		}
		close(started)
		<-release
		plan := core.GoalPlan{GoalID: f.p.Goal.ID, ProfileID: f.p.ID, ProfileVersion: f.p.Version, ObservationID: o.ID, Decision: "propose", Action: "start", EvidenceIDs: []string{o.ID}, Reason: "종료 상태 관찰; start 후 기능 검사 필요"}
		plan.Reason = core.GoalReasonReferences(f.p, o)[plan.Decision]
		b, _ := json.Marshal(plan)
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(b)}}}})
	}))
	defer model.Close()
	llm, _ := openLLMSettings(filepath.Join(t.TempDir(), "llm.json"))
	if err = llm.save(llmConfig{URL: model.URL + "/v1/chat/completions", Model: "local-test"}); err != nil {
		t.Fatal(err)
	}
	q := testAnalysisQueue(t, f.o.store)
	mux := http.NewServeMux()
	registerServiceRecovery(mux, f.runtime)
	registerServiceGoalPlans(mux, f.runtime, q, llm)
	request := func(role, path string, input any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(input)
		r := httptest.NewRequest("POST", "/api/service-profiles/"+f.p.ID+path, strings.NewReader(string(b)))
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	in := map[string]string{"profile_version": f.p.Version, "observation_id": o.ID}
	if w := request("viewer", "/goal-plans", in); w.Code != 403 {
		t.Fatal(w.Code)
	}
	before := f.o.store.ServiceRecoveryView(f.p.ID)
	if w := request("operator", "/goal-plans", in); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	<-started
	// The request returned while inference is blocked, without SSH or attempts.
	if f.executed.Load() != 0 || len(f.o.store.ServiceRecoveryAttempts(f.p.ID, 100)) != 0 {
		t.Fatal("planning executed")
	}
	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err = q.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
	j, _ := f.o.store.LatestAnalysis("service-goal:" + f.p.ID)
	if j.State != "succeeded" || j.Plan == nil {
		t.Fatal(j)
	}
	if w := request("admin", "/recovery/approve", in); w.Code != 409 {
		t.Fatal("plan-less approval", w.Code)
	}
	in["plan_id"] = j.ID
	if w := request("admin", "/recovery/approve", in); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	v := f.o.store.ServiceRecoveryView(f.p.ID)
	if v.Grant.PlanID != j.ID || before.Budget != v.Budget {
		t.Fatal("wrong approval or planning changed budget")
	}
	read := f.o.remote
	f.o.remote = func(ctx context.Context, a string, c sshCredential, args ...string) ([]byte, error) {
		if strings.Contains(args[0], "Read-only identity/tools/capability") {
			return preflightAnswer("alice", 1001, false, "not_required"), nil
		}
		return read(ctx, a, c, args...)
	}
	if w := request("operator", "/recovery/dry-run", map[string]string{"profile_version": f.p.Version, "plan_id": j.ID}); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	} else {
		var report servicePreflight
		json.Unmarshal(w.Body.Bytes(), &report)
		if !report.Eligible || report.Executed || report.PlanID != j.ID {
			t.Fatal(w.Body.String())
		}
	}
	if f.executed.Load() != 0 {
		t.Fatal("dry-run executed")
	}
	f.runtime.engine.RunOnce(context.Background())
	if f.executed.Load() != 0 {
		t.Fatal("scheduler executed goal plan")
	}
	if _, err = f.runtime.engine.Recover(context.Background(), f.p.ID); err == nil {
		t.Fatal("unreviewed goal execution")
	}
	a, err := f.runtime.engine.RecoverReviewed(ctx, f.p.ID, service.RecoveryReview{ProfileVersion: f.p.Version, ObservationID: o.ID, GrantID: v.Grant.ID, PlanID: j.ID})
	if err != nil || a.State != "verified" || a.PlanID != j.ID || len(a.VerificationIDs) != 2 {
		t.Fatal(a, err)
	}
}

func TestGoalPlanInferenceDoesNotPublishAfterEvidenceChange(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	f.p.Goal = &core.ServiceGoal{ID: "restore", Objective: "Restore", SuccessConditions: []string{"runtime_normal", "functional_passed"}, AllowedActions: []string{"start"}}
	f.p, _ = f.o.store.SaveServiceProfile(f.p)
	f.o.inspect(context.Background(), f.p.ID)
	o := f.o.store.ServiceRecoveryView(f.p.ID).Observation
	started, release := make(chan struct{}), make(chan struct{})
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		plan := core.GoalPlan{GoalID: "restore", ProfileID: f.p.ID, ProfileVersion: f.p.Version, ObservationID: o.ID, Decision: "hold", EvidenceIDs: []string{o.ID}, Reason: "insufficient evidence"}
		plan.Reason = core.GoalReasonReferences(f.p, o)[plan.Decision]
		b, _ := json.Marshal(plan)
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(b)}}}})
	}))
	defer model.Close()
	llm, _ := openLLMSettings(filepath.Join(t.TempDir(), "llm.json"))
	llm.save(llmConfig{URL: model.URL + "/v1/chat/completions", Model: "test"})
	q := testAnalysisQueue(t, f.o.store)
	mux := http.NewServeMux()
	registerServiceGoalPlans(mux, f.runtime, q, llm)
	b, _ := json.Marshal(map[string]string{"profile_version": f.p.Version, "observation_id": o.ID})
	r := httptest.NewRequest("POST", "/api/service-profiles/"+f.p.ID+"/goal-plans", strings.NewReader(string(b)))
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: "operator"}))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	<-started
	f.o.inspect(context.Background(), f.p.ID)
	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := q.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
	j, _ := f.o.store.LatestAnalysis("service-goal:" + f.p.ID)
	if j.State != "stale" {
		t.Fatal(j)
	}
}
