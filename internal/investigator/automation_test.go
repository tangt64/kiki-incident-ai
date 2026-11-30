package investigator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAutomationCodeLocalLLMContract(t *testing.T) {
	for _, scenario := range []string{"valid", "extra", "truncated", "malformed", "redirect", "error", "empty", "oversize"} {
		t.Run(scenario, func(t *testing.T) {
			model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if scenario == "redirect" {
					http.Redirect(w, r, "http://127.0.0.1:1", 302)
					return
				}
				if scenario == "error" {
					w.WriteHeader(500)
					return
				}
				var in map[string]any
				_ = json.NewDecoder(r.Body).Decode(&in)
				format, _ := in["response_format"].(map[string]any)
				schema, _ := format["json_schema"].(map[string]any)
				if format["type"] != "json_schema" || schema["strict"] != true {
					t.Error("strict structured output missing")
				}
				if in["model"] != "test-local" || in["response_format"] == nil || in["tools"] != nil {
					t.Error("generation contract missing")
				}
				draft := map[string]any{"code": "#!/bin/sh\necho draft\n", "notes": "별도 검토 필요"}
				if scenario == "extra" {
					draft["execute"] = true
				}
				if scenario == "empty" {
					draft["code"] = ""
				}
				if scenario == "oversize" {
					draft["code"] = strings.Repeat("a", 32769)
				}
				raw, _ := json.Marshal(draft)
				content := string(raw)
				if scenario == "malformed" {
					content = "not JSON"
				}
				finish := "stop"
				if scenario == "truncated" {
					finish = "length"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}, "finish_reason": finish}}})
			}))
			defer model.Close()
			v, err := (Client{Endpoint: model.URL + "/v1/chat/completions", Model: "test-local"}).GenerateAutomation(context.Background(), "shell", "hello", "test", "")
			if scenario == "valid" {
				if err != nil || !strings.Contains(v.Code, "echo draft") {
					t.Fatalf("%+v %v", v, err)
				}
			} else if err == nil {
				t.Fatal("invalid model response accepted")
			}
		})
	}
	for _, endpoint := range []string{"https://external.invalid/v1/chat/completions", "http://127.0.0.1:8080/not-chat", "http://user:secret@127.0.0.1:8080/v1/chat/completions"} {
		if _, err := (Client{Endpoint: endpoint, Model: "local"}).GenerateAutomation(context.Background(), "shell", "x", "", ""); err == nil {
			t.Fatal("nonlocal or invalid endpoint accepted")
		}
	}
}
