package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/universal"
)

// Explicit opt-in: only the isolated WSL fixture's loopback SSH server and
// UUID-owned service may be used. Production addresses/credentials are excluded.
func TestUniversalIsolatedRealSSH(t *testing.T) {
	cfg := os.Getenv("KIKI_UNIVERSAL_SSH_FIXTURE")
	if cfg == "" {
		t.Skip("isolated WSL SSH fixture required")
	}
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Distro, Directory, Unit string
		Port                    int
	}
	if json.Unmarshal(raw, &f) != nil || f.Distro != "Deployment-Isolated-Linux" || !strings.HasPrefix(f.Directory, "/run/kiki-universal-it-") || !strings.HasPrefix(f.Unit, "kiki-universal-lab-") || !universalUnit.MatchString(f.Unit) || f.Port < 1024 {
		t.Fatal("owned fixture required")
	}
	u, fixture := universalFixture(t)
	u.policy.RepairPatterns = []string{"kiki-universal-lab-*.service"}
	denyJournal := os.Getenv("KIKI_UNIVERSAL_JOURNAL_DENIED") == "1"
	executions := 0
	fixture.o.remote = func(ctx context.Context, address string, c sshCredential, args ...string) ([]byte, error) {
		if address != "192.0.2.10" || c.User != "root" || len(args) != 1 {
			t.Fatal("unexpected fixture target")
		}
		input := decodeRecoveryCommand(t, args[0])
		if input["operation"] == "restart" {
			executions++
		}
		remoteCommand := args[0]
		if denyJournal && input["operation"] == "diagnostics" {
			remoteCommand = "runuser -u nobody -- " + remoteCommand
		}
		command := exec.CommandContext(ctx, "ssh", "-F", "/dev/null", "-T", "-i", f.Directory+"/client_key", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+f.Directory+"/known_hosts", "-o", "ConnectTimeout=5", "-p", fmtPortUniversalTest(f.Port), "root@127.0.0.1", remoteCommand)
		return command.Output()
	}
	if endpoint := os.Getenv("KIKI_UNIVERSAL_LLM"); endpoint != "" {
		_ = u.llm.save(llmConfig{URL: endpoint, Model: os.Getenv("KIKI_UNIVERSAL_MODEL")})
	} else {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var request struct {
				Messages []struct {
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&request)
			var input struct {
				Evidence universal.Evidence `json:"evidence"`
				Actions  []string           `json:"allowed_actions"`
			}
			_ = json.Unmarshal([]byte(request.Messages[1].Content), &input)
			action := "hold"
			for _, a := range input.Actions {
				if a == "restart" || a == "inspect" {
					action = a
				}
			}
			b, _ := json.Marshal(universal.Choice{EvidenceID: input.Evidence.ID, Action: action, Reason: "fixture failed service"})
			_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(b)}}}})
		}))
		defer server.Close()
		_ = u.llm.save(llmConfig{URL: server.URL + "/v1/chat/completions", Model: "contract-fixture-not-real-weights"})
	}
	u.engine.Wait = func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	if err := u.engine.Run(universalTestContext(t)); err != nil {
		t.Fatal(err)
	}
	l, _ := u.engine.Snapshot()
	found := false
	for _, r := range l.Records {
		if r.Resource.Name == f.Unit {
			found = true
			if denyJournal {
				if executions != 0 || len(l.Attempts) != 0 || r.State != "held" || len(r.Evidence) < 2 || r.Evidence[len(r.Evidence)-1].DiagnosticsStatus == "complete" {
					t.Fatalf("incomplete diagnostics did not block recovery: %+v", r)
				}
			} else if r.State != "recovered" || len(r.Evidence) < 3 {
				t.Fatalf("real SSH recovery failed: %+v", r)
			}
		}
	}
	if !found {
		t.Fatal("owned failed unit not automatically discovered")
	}
	out := os.Getenv("KIKI_UNIVERSAL_SSH_RESULT")
	if out != "" {
		b, _ := json.MarshalIndent(map[string]any{"passed": true, "journal_permission_denied": denyJournal, "executions": executions, "real_ssh": true, "real_systemd": true, "real_model": os.Getenv("KIKI_UNIVERSAL_LLM") != "", "ledger": l}, "", "  ")
		if err = os.WriteFile(filepath.Clean(out), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
func fmtPortUniversalTest(v int) string { return fmt.Sprint(v) }
