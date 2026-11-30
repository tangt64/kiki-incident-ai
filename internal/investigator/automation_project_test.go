package investigator

import (
	"context"
	"encoding/json"
	"kiki-incident-ai/internal/codegen"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAutomationProjectLocalLLMContract(t *testing.T) {
	for _, scenario := range []string{"valid", "path escape", "extra", "truncated", "malformed"} {
		t.Run(scenario, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var in map[string]any
				_ = json.NewDecoder(r.Body).Decode(&in)
				format, _ := in["response_format"].(map[string]any)
				if format["type"] != "json_schema" || in["tools"] != nil {
					t.Error("project contract")
				}
				files := []map[string]string{{"path": "site.yml", "content": "- hosts: test\n  roles: [web]\n"}, {"path": "roles/web/tasks/main.yml", "content": "- ansible.builtin.debug: {msg: draft}\n"}}
				if scenario == "path escape" {
					files[1]["path"] = "../escape"
				}
				draft := map[string]any{"files": files, "notes": "검토 필요"}
				if scenario == "extra" {
					draft["execute"] = true
				}
				b, _ := json.Marshal(draft)
				content := string(b)
				if scenario == "malformed" {
					content = "not JSON"
				}
				finish := "stop"
				if scenario == "truncated" {
					finish = "length"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}, "finish_reason": finish}}})
			}))
			defer srv.Close()
			v, err := (Client{Endpoint: srv.URL + "/v1/chat/completions", Model: "local"}).GenerateAutomationProject(context.Background(), "ansible", "create role", "", "")
			if scenario == "valid" {
				if err != nil || len(v.Files) != 2 {
					t.Fatalf("%+v %v", v, err)
				}
			} else if err == nil {
				t.Fatal("invalid project output accepted")
			}
		})
	}
}

func TestAutomationProjectPromptExamples(t *testing.T) {
	for _, engine := range []string{"ansible", "terraform"} {
		_, example := automationProjectPrompt(engine)
		var p AutomationProjectDraft
		if err := json.Unmarshal([]byte(example), &p); err != nil {
			t.Fatal(err)
		}
		r := codegen.ValidateProject(engine, p.Files)
		if r.Status != "review_required" {
			t.Fatalf("invalid %s example: %+v", engine, r)
		}
	}
}
