package main

import (
	"context"
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestStudioLocalLab(t *testing.T) {
	if os.Getenv("KIKI_STUDIO_TEST") != "local" {
		t.Skip()
	}
	cmd := exec.Command("python", "-X", "utf8", "../tests/office/lab.py")
	cmd.Dir = "../../output"
	cmd.Stderr = os.Stderr
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Process.Kill(); cmd.Wait() }()
	enc, dec := json.NewEncoder(in), json.NewDecoder(out)
	ask := func(x any) string {
		enc.Encode(x)
		var s string
		if err := dec.Decode(&s); err != nil || s == "" {
			panic(fmt.Sprint(err, " empty result"))
		}
		return s
	}
	if ask("status") != "down" {
		t.Fatal("fault not detected")
	}
	c, id, count := autonomyFixture(t, "autonomous")
	c.activities = &agentActivityRegistry{store: c.store}
	c.sweep = &recoverySweep{ctx: context.Background()}
	c.analysisQueue = testAnalysisQueue(t, c.store)
	snap := func(name string) {
		old := c.llm
		c.llm = &llmSettings{}
		rec := httptest.NewRecorder()
		c.crewFeed(rec)
		c.llm = old
		if err := os.WriteFile("../../output/"+name+".json", rec.Body.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c.respond = func(ctx context.Context, role, facts, prior string) (string, error) {
		snap("office-" + role)
		s := ask([]string{role, facts, prior})
		t.Log(role, s)
		return s, nil
	}
	orig := c.runbooks.invoke
	c.runbooks.invoke = func(ctx context.Context, i core.Incident, step string) ([]byte, error) {
		if step == "execute" {
			if ask("recover") != "up" {
				return nil, fmt.Errorf("failed")
			}
			t.Log("SSH recover OK")
		}
		return orig(ctx, i, step)
	}
	remote := c.runbooks.taskRemote
	c.runbooks.taskRemote = func(ctx context.Context, h string, cred sshCredential, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "--property=ActiveState") {
			if ask("status") != "up" {
				return []byte("failed\n"), nil
			}
			t.Log("SSH verification OK")
		}
		return remote(ctx, h, cred, args...)
	}
	scheduledFailure(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	if err := c.analysisQueue.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
	job, _ := c.store.LatestAnalysis("discussion:node")
	t.Log(job.State, len(job.Messages), job.Error)
	if len(job.Messages) != 3 {
		t.FailNow()
	}
	scheduledFailure(t, c)
	waitAnalysis(t, c.analysisQueue)
	snap("office-final")
	v, _ := c.store.Get(id)
	t.Log(*count, v.Status, c.sweep.snapshot().Rows[id].Stage)
	if *count != 1 || v.Status != "resolved" || ask("status") != "up" || c.sweep.snapshot().Rows[id].Stage != "closed" {
		t.Fail()
	}
}
