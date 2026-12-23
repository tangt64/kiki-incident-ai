package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

// 실제 실행기 잠금으로 경합만 만든다. 외부 노드로 명령을 보내지 않는다.
func TestOfficeExecutionFeed(t *testing.T) {
	store, err := core.Open(t.TempDir() + "/office.json")
	if err != nil {
		t.Fatal(err)
	}
	runtime := newExecutionAgentRuntime(store)
	c := &conversationCoordinator{llm: &llmSettings{}, store: store, runbooks: &runbookService{agentRuntime: runtime}}
	read := func() []agentActivity {
		t.Helper()
		rec := httptest.NewRecorder()
		c.crewFeed(rec)
		for _, private := range []string{"192.0.2.77", "node-office-private"} {
			if strings.Contains(rec.Body.String(), private) {
				t.Fatalf("협업 피드에 실행 대상 노출")
			}
		}
		var feed struct {
			Activity []agentActivity
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &feed); err != nil {
			t.Fatal(err)
		}
		return feed.Activity
	}
	target := core.Incident{Host: "node-office-private"}
	end, err := runtime.begin(target, "192.0.2.77", 22, "ansible", "check")
	if err != nil {
		t.Fatal(err)
	}
	defer end(nil)
	if v := read(); len(v) != 1 || v[0].Role != "executor" || v[0].State != "running" || v[0].Action != "대상 상태 점검 중" {
		t.Fatalf("실행기 점검 표시 오류: %+v", v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		finish, err := runtime.beginContext(ctx, target, "192.0.2.77", 22, "shell", "execute")
		if err == nil {
			finish(nil)
		}
		done <- err
	}()
	for {
		if v := read(); len(v) == 2 && v[0].State == "running" && v[1].State == "queued" {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("노드 잠금 대기 누락")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != context.Canceled {
		t.Fatalf("대기 취소 오류: %v", err)
	}
	end(nil)
	if v := read(); len(v) != 0 {
		t.Fatalf("완료/취소된 실행이 노출됨: %+v", v)
	}
}
