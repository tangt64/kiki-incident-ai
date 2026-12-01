package main

import (
	"context"
	"encoding/json"
	"errors"
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
)

func TestAgentActivityConcurrentWorkAndCompletion(t *testing.T) {
	a := &agentActivityRegistry{}
	finish1 := a.begin("observer", "analysis", "node-1 analysis", []agentTarget{{Host: "node-1"}})
	finish2 := a.begin("observer", "ssh", "node-2 read", []agentTarget{{Host: "node-2", Address: "192.0.2.2", Port: 2222}})
	if len(a.snapshot()) != 2 {
		t.Fatal("concurrent access hidden")
	}
	finish2(errors.New("connect failed"))
	finish2(nil)
	active := a.snapshot()
	if len(active) != 1 || active[0].Targets[0].Host != "node-1" || active[0].State != "running" {
		t.Fatal(active)
	}
	finish1(nil)
	latest := a.snapshot()
	if len(latest) != 1 || latest[0].Targets[0].Host != "node-2" || latest[0].State != "failed" {
		t.Fatal("older completion replaced newer access", latest)
	}
}

func TestAgentTargetMetadataDoesNotExposeCredentialsOrInventAddresses(t *testing.T) {
	store, err := core.Open(t.TempDir() + "/nodes.json")
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterNode("node-1", "192.0.2.1")
	credentials, err := openSSHCredentials(t.TempDir() + "/ssh.json")
	if err != nil {
		t.Fatal(err)
	}
	credentials.save("node-1", sshCredential{User: "rocky", Password: "secret-never-in-metadata", Port: 2222})
	a := &agentActivityRegistry{store: store, credentials: credentials}
	targets := a.targets([]string{"node-1", "demo-node-1", "node-1"})
	if len(targets) != 2 || targets[0].Port != 2222 || targets[1].Address != "" || targets[1].Registered {
		t.Fatal(targets)
	}
	data, _ := json.Marshal(targets)
	if strings.Contains(string(data), "secret-never-in-metadata") || strings.Contains(string(data), "rocky") {
		t.Fatal("credential leaked")
	}
}

func TestDiscussionActivityTracksActualEvidenceScopeAndRole(t *testing.T) {
	store, err := core.Open(t.TempDir() + "/nodes.json")
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterNode("node-1", "192.0.2.1")
	store.RegisterNode("node-2", "192.0.2.2")
	a := &agentActivityRegistry{store: store}
	c := &conversationCoordinator{store: store, activities: a, analysisQueue: testAnalysisQueue(t, store)}
	c.respond = func(ctx context.Context, role, facts, prior string) (string, error) {
		discussions := a.discussionStatuses()
		if len(discussions) != 1 || discussions[0].Speaker != role || strings.Join(discussions[0].Participants, ",") != "observer,proposer,auditor" {
			t.Errorf("wrong discussion turn: %+v", discussions)
		}
		snapshot := a.snapshot()
		current := agentActivity{}
		for _, activity := range snapshot {
			if activity.Role == role && activity.State == "running" {
				current = activity
				break
			}
		}
		if current.Role != role || current.State != "running" || current.Mode != "analysis" || len(current.Targets) != 2 {
			t.Fatalf("wrong live analysis scope %+v", snapshot)
		}
		return "근거를 확인했습니다.", nil
	}
	if !c.discuss(context.Background(), "round-test", []core.NodeInspection{{Host: "node-1"}, {Host: "node-2"}}, core.Incident{}, remediationPlan{}, errors.New("execution held")) {
		t.Fatal("discussion failed")
	}
	waitAnalysis(t, c.analysisQueue)
	if active := a.discussionStatuses(); len(active) != 0 {
		t.Fatalf("finished discussion still active: %+v", active)
	}
	snapshot := a.snapshot()
	if len(snapshot) != 3 {
		t.Fatal(snapshot)
	}
	for _, v := range snapshot {
		if v.State != "completed" || v.Mode != "analysis" {
			t.Fatal(v)
		}
	}
}
