package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestPeerReviewRebuttal(t *testing.T) {
	c, id, _ := autonomyFixture(t, "autonomous")
	c.analysisQueue = testAnalysisQueue(t, c.store)
	var turns []string
	c.respond = func(ctx context.Context, role, facts, prior string) (string, error) {
		turns = append(turns, role)
		switch len(turns) {
		case 1:
			return "[관측] 실패 [미확인] 원인", nil
		case 2:
			if !strings.Contains(prior, "관측") {
				t.Error("missing observation")
			}
			return "[이견] 통신 단절일 수도 있음", nil
		case 3:
			if !strings.Contains(prior, "통신 단절") {
				t.Error("missing counterargument")
			}
			return "[정정] 원격 상태 재확인 필요", nil
		case 4:
			if !strings.Contains(prior, "정정") {
				t.Error("missing correction")
			}
			return "[보류] 기능 검사 필요", nil
		}
		t.Error("extra call")
		return "", nil
	}
	i, _ := c.store.Get(id)
	if !c.discuss(context.Background(), "peer", []core.NodeInspection{{Host: i.Host, At: time.Now(), Status: "critical"}}, i, remediationPlan{}, nil) {
		t.Fatal("not queued")
	}
	waitAnalysis(t, c.analysisQueue)
	job, _ := c.store.LatestAnalysis("discussion:node")
	if strings.Join(turns, ",") != "observer,proposer,observer,auditor" || len(job.Messages) != 4 {
		t.Fatal(turns, job.Error, len(job.Messages))
	}
	for k, want := range []string{"proposer", "observer", "auditor", ""} {
		if got := discussionRecipient(job.Messages, k); got != want {
			t.Errorf("%d: %q want %q", k, got, want)
		}
	}
}
