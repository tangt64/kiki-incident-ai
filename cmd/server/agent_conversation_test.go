package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func TestApprovedAutoRepairRunsOnceAfterAudit(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("node-01", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	line := `{"_HOSTNAME":"node-01","UNIT":"demo-app.service","PRIORITY":"3","MESSAGE":"demo-app.service: Failed with result 'exit-code'."}`
	if _, err := store.Ingest(strings.NewReader(line), "journal", "node-01", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Correlate(); err != nil {
		t.Fatal(err)
	}
	incident := store.List()[0]
	if _, err := store.Diagnose(incident.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.Approve(incident.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	incident, _ = store.Get(incident.ID)
	runner := &runbookService{store: store, execution: true, busy: make(chan struct{}, 1)}
	calls := map[string]int{}
	runner.invoke = func(_ context.Context, _ core.Incident, mode string) ([]byte, error) {
		calls[mode]++
		if mode == "list" {
			return []byte("    hosts (1):\n      node-01\n"), nil
		}
		return []byte("ok"), nil
	}
	plan, err := remediationFor(incident, runner)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := runner.inventoryFor(incident)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := playbookFingerprint([]byte(plan.RepairPlaybook), inventory)
	if err := store.AuthorizeAutoRemediation(incident.ID, fingerprint, "admin"); err != nil {
		t.Fatal(err)
	}
	auto, err := openAutomationSettings(filepath.Join(t.TempDir(), "automation.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := auto.save(automationConfig{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	releaseModel := make(chan struct{})
	defer close(releaseModel)
	coordinator := &conversationCoordinator{store: store, runbooks: runner, automation: auto, analysisQueue: testAnalysisQueue(t, store), respond: func(ctx context.Context, role, facts, prior string) (string, error) {
		select {
		case <-releaseModel:
			return "advisory only", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}}
	inspection := core.NodeInspection{Host: "node-01", At: time.Now().UTC(), Status: "critical"}
	roundDone := make(chan struct{})
	go func() {
		coordinator.round(context.Background(), "test", []core.NodeInspection{inspection})
		close(roundDone)
	}()
	select {
	case <-roundDone:
	case <-time.After(2 * time.Second):
		t.Fatal("approved recovery waited for model discussion")
	}
	incident, _ = store.Get(incident.ID)
	if len(incident.RunbookRuns) != 2 || incident.RunbookRuns[0].Mode != "check" || incident.RunbookRuns[1].Mode != "execute" || calls["execute"] != 1 {
		t.Fatalf("runs=%+v calls=%+v", incident.RunbookRuns, calls)
	}
	if messages := store.RecentAgentMessages(20); len(messages) < 5 || messages[len(messages)-1].Role != "auditor" {
		t.Fatalf("messages=%+v", messages)
	}
	coordinator.round(context.Background(), "test", []core.NodeInspection{inspection})
	if calls["execute"] != 1 {
		t.Fatal("automatic repair repeated")
	}
}

func TestAutoRepairAuditBlocksMissingKey(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode("node-01", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	runner := &runbookService{store: store, execution: true}
	auto, err := openAutomationSettings(filepath.Join(t.TempDir(), "automation.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := auto.save(automationConfig{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	coordinator := &conversationCoordinator{store: store, runbooks: runner, automation: auto}
	incident := core.Incident{Host: "node-01", Unit: "systemd-journal-remote.service", Status: "approved", ApprovedBy: "operator", LastSeen: time.Now().UTC(), Evidence: []core.Evidence{{Message: "Failed to read key from file '/etc/ssl/private/journal-remote.pem': No such file or directory"}}}
	plan, err := remediationFor(incident, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.audit(incident, plan, []core.NodeInspection{{Host: "node-01", At: time.Now().UTC(), Status: "critical"}}); err == nil || !strings.Contains(err.Error(), "키 파일") {
		t.Fatalf("audit did not block missing key: %v", err)
	}
}

func TestConversationDoesNotRepeatSameOpinion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.json")
	store, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := &conversationCoordinator{store: store}
	coordinator.say("first", "auditor", "node-01", "inc-01", "자동 실행에 반대합니다. 승인 근거가 없습니다.")
	coordinator.say("second", "observer", "", "", "노드 상태가 정상입니다.")
	coordinator.say("second", "auditor", "node-01", "inc-01", "자동 실행에 반대합니다. 승인 근거가 없습니다.")
	if got := len(store.RecentAgentMessages(10)); got != 2 {
		t.Fatalf("same opinion repeated: %d messages", got)
	}
	store, err = core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.store = store
	coordinator.say("third", "auditor", "node-01", "inc-01", "자동 실행에 반대합니다. 승인 근거가 없습니다.")
	coordinator.say("third", "auditor", "node-01", "inc-01", "새 근거가 확인되어 사전 점검에 동의합니다.")
	coordinator.say("fourth", "auditor", "node-01", "inc-01", "자동 실행에 반대합니다. 승인 근거가 없습니다.")
	if got := len(store.RecentAgentMessages(10)); got != 4 {
		t.Fatalf("changed opinion not recorded: %d messages", got)
	}
}

func TestLLMDiscussionSharesOpinionsAndOnlyRunsOnEvidenceChange(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "incidents.json"))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	coordinator := &conversationCoordinator{store: store, analysisQueue: testAnalysisQueue(t, store)}
	coordinator.respond = func(_ context.Context, role, facts, prior string) (string, error) {
		calls++
		if !strings.Contains(facts, `"host":"node-01"`) {
			t.Fatalf("missing evidence: %s", facts)
		}
		switch role {
		case "observer":
			if prior != "" {
				t.Fatal("observer received another opinion")
			}
			return "장애 증거는 부족합니다.", nil
		case "proposer":
			if !strings.Contains(prior, "장애 증거는 부족합니다") {
				t.Fatalf("proposer did not see observer: %s", prior)
			}
			return "검사 의견에 반대합니다. 서비스 실패 로그가 있습니다.", nil
		default:
			if !strings.Contains(prior, "검사 의견에 반대합니다") {
				t.Fatalf("auditor did not see proposer: %s", prior)
			}
			return "조치 의견에 부분 동의합니다. 자동 실행 정책은 차단되지 않습니다.", nil
		}
	}
	inspection := []core.NodeInspection{{Host: "node-01", Status: "unknown", Summary: "근거 부족"}}
	coordinator.round(context.Background(), "scheduled", inspection)
	waitAnalysis(t, coordinator.analysisQueue)
	coordinator.round(context.Background(), "scheduled", inspection)
	waitAnalysis(t, coordinator.analysisQueue)
	if calls != 3 {
		t.Fatalf("unchanged evidence repeated: calls=%d messages=%+v", calls, store.RecentAgentMessages(10))
	}
	for _, message := range store.RecentAgentMessages(10) {
		if message.Source != "llm" {
			continue
		}
		if message.ContextHash == "" {
			t.Fatalf("model opinion not labeled: %+v", message)
		}
		if message.Role == "auditor" && (strings.Contains(message.Text, "차단되지 않습니다") || !strings.Contains(message.Text, "시스템 정책: 자동 실행 보류")) {
			t.Fatalf("model overrode execution policy: %+v", message)
		}
	}
	inspection[0].Status = "critical"
	coordinator.round(context.Background(), "scheduled", inspection)
	waitAnalysis(t, coordinator.analysisQueue)
	if calls != 6 {
		t.Fatalf("changed evidence did not trigger discussion: %d", calls)
	}
}
