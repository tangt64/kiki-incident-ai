package investigator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func TestLocalGoalStructuredOutputAndFailures(t *testing.T) {
	uid := 1001
	p := core.ServiceProfile{ID: "web", Version: "v1", Resource: core.ResourceRef{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "alice"}, Goal: &core.ServiceGoal{ID: "restore", Objective: "HTTP health", SuccessConditions: []string{"runtime_normal", "functional_passed"}, AllowedActions: []string{"start"}}, Recovery: core.RecoveryPolicy{AllowedActions: []string{"start"}}}
	o := core.ServiceObservation{ID: "obs1", ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), RuntimeVerified: true, UID: &uid, ContainerID: "container", State: "stopped", RuntimeState: "exited", FunctionalState: "skipped", At: time.Now(), CompletedAt: time.Now(), Findings: []core.ServiceFinding{{Detail: strings.Repeat("x", 500)}}}
	valid := core.GoalPlan{GoalID: "restore", ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: o.ID, Decision: "propose", Action: "start", EvidenceIDs: []string{o.ID}, Reason: "Observed failure"}
	valid.Reason = core.GoalReasonReferences(p, o)[valid.Decision]
	raw, _ := json.Marshal(valid)
	for _, scenario := range []string{"valid", "hold", "malformed", "extra-command", "wrong-evidence", "unsupported-action", "false-success", "unsupported-reason", "redirect", "http-error", "timeout"} {
		t.Run(scenario, func(t *testing.T) {
			model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if scenario == "redirect" {
					http.Redirect(w, r, "http://127.0.0.1:1/secret", 302)
					return
				}
				if scenario == "http-error" {
					w.WriteHeader(503)
					return
				}
				if scenario == "timeout" {
					<-r.Context().Done()
					return
				}
				var request map[string]any
				if json.NewDecoder(r.Body).Decode(&request) != nil {
					t.Error("invalid request")
				}
				if request["response_format"].(map[string]any)["type"] != "json_object" {
					t.Error(request)
				}
				content := string(raw)
				v := valid
				switch scenario {
				case "hold":
					v.Decision = "hold"
					v.Action = ""
				case "malformed":
					content = "```json\n" + content + "\n```"
				case "extra-command":
					content = strings.TrimSuffix(content, "}") + `,"command":"rm -rf /"}`
				case "wrong-evidence":
					v.EvidenceIDs = []string{"invented"}
				case "unsupported-action":
					v.Action = "mount"
				case "unsupported-reason":
					v.Reason = "기능 검증이 완료되었고 복구되었습니다."
				case "false-success":
					v.Decision = "satisfied"
					v.Action = ""
				}
				if scenario != "malformed" && scenario != "extra-command" {
					if scenario == "hold" {
						v.Reason = core.GoalReasonReferences(p, o)[v.Decision]
					}
					b, _ := json.Marshal(v)
					content = string(b)
				}
				json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}}}})
			}))
			defer model.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			if scenario == "timeout" {
				cancel()
				ctx, cancel = context.WithCancel(context.Background())
				cancel()
			}
			defer cancel()
			plan, err := (Client{Endpoint: model.URL + "/v1/chat/completions", Model: "qwen3"}).PlanServiceGoal(ctx, p, o)
			if scenario == "valid" || scenario == "hold" {
				if err != nil || plan.ObservationID != o.ID {
					t.Fatal(plan, err)
				}
			} else if err == nil {
				t.Fatal("invalid response accepted", plan)
			}
			if len(o.Findings[0].Detail) != 500 {
				t.Fatal("caller evidence mutated")
			}
		})
	}
	for _, endpoint := range []string{"https://api.openai.com/v1/chat/completions", "http://192.0.2.1/v1/chat/completions", "http://localhost/v1/chat/completions?key=x", "http://user:secret@localhost/v1/chat/completions"} {
		if LocalGoalEndpoint(endpoint) {
			t.Fatal("nonlocal/credential endpoint", endpoint)
		}
	}
}

func TestGoalAssessmentRetainsBlockerBeyondDiagnosticTextLimit(t *testing.T) {
	uid := 1001
	p := core.ServiceProfile{ID: "web", Version: "v1", Resource: core.ResourceRef{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "alice"}, Goal: &core.ServiceGoal{ID: "restore", Objective: "Restore health", SuccessConditions: []string{"runtime_normal", "functional_passed"}, AllowedActions: []string{"start"}}, Recovery: core.RecoveryPolicy{AllowedActions: []string{"start"}}}
	o := core.ServiceObservation{ID: "obs", ProfileVersion: p.Version, Resource: p.Resource, RuntimeVerified: true, UID: &uid, ContainerID: "container", State: "stopped", RuntimeState: "exited", At: time.Now(), CompletedAt: time.Now()}
	o.Findings = make([]core.ServiceFinding, 65)
	o.Findings[64] = core.ServiceFinding{Area: "configuration", State: "failed", Code: "config.invalid"}
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
			t.Error("invalid request")
			w.WriteHeader(500)
			return
		}
		var data struct {
			Assessment  core.GoalAssessment     `json:"proposal_assessment"`
			Observation core.ServiceObservation `json:"observation"`
		}
		if err := json.Unmarshal([]byte(request.Messages[1].Content), &data); err != nil {
			t.Error(err)
		}
		if data.Assessment.CandidateAction != "" || len(data.Assessment.HoldReasons) == 0 || len(data.Observation.Findings) != 64 {
			t.Error("truncated findings hid a blocker", data.Assessment)
		}
		plan := core.GoalPlan{GoalID: p.Goal.ID, ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: o.ID, Decision: "hold", EvidenceIDs: []string{o.ID}, Reason: "설정 오류로 보류"}
		plan.Reason = core.GoalReasonReferences(p, o)[plan.Decision]
		b, _ := json.Marshal(plan)
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(b)}}}})
	}))
	defer model.Close()
	if _, err := (Client{Endpoint: model.URL + "/v1/chat/completions", Model: "local"}).PlanServiceGoal(context.Background(), p, o); err != nil {
		t.Fatal(err)
	}
	if len(o.Findings) != 65 {
		t.Fatal("caller evidence mutated")
	}
}
