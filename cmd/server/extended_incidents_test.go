package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExtendedContainerStateAndPlans(t *testing.T) {
	store, err := core.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.RegisterNode("rocky", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	cfg := &automationSettings{path: filepath.Join(t.TempDir(), "scope.json")}
	if err = cfg.save(automationConfig{NonSystemd: true}); err != nil {
		t.Fatal(err)
	}
	s := newRunbookService(store)
	s.automation = cfg
	v := core.Incident{Host: "rocky", Unit: "libpod-conmon-" + strings.Repeat("a", 64) + ".scope", Status: "approved", ApprovedBy: "operator", LastSeen: time.Now()}
	for _, tc := range []struct{ state, need string }{{"running 0", "unnecessary"}, {"exited 0", "unnecessary"}, {"exited 1", "required"}, {"paused 0", "investigate"}} {
		s.taskRemote = func(context.Context, string, sshCredential, ...string) ([]byte, error) { return []byte(tc.state), nil }
		d := s.assessResponse(context.Background(), v)
		if d.Need != tc.need {
			t.Fatalf("%s: %+v", tc.state, d)
		}
		v.ResponseDecision = &d
		p, err := remediationFor(v, s)
		if err != nil {
			t.Fatal(err)
		}
		if tc.need == "required" {
			if p.Kind != "container-start-review" {
				t.Fatal(p.Kind)
			}
			for _, engine := range []string{"ansible", "shell", "opentofu"} {
				plan, err := s.incidentEnginePlan(v, engine)
				if err != nil || !plan.Executable {
					t.Fatalf("%s: %+v %v", engine, plan, err)
				}
			}
		} else if p.RepairPlaybook != "" || p.Kind != "inspect-only" {
			t.Fatalf("unsafe repair for %s", tc.state)
		}
	}
	v.Unit = "libpod-conmon-abc;rm.scope"
	v.ResponseDecision = &core.ResponseDecision{Need: "required", Source: "ssh-podman"}
	p, err := remediationFor(v, s)
	if err != nil || p.RepairPlaybook != "" {
		t.Fatal("nonexact container accepted")
	}
	cfg.value.NonSystemd = false
	if _, err = remediationFor(v, s); err == nil {
		t.Fatal("disabled scope accepted")
	}
}

// Exercise Ansible's real YAML/Jinja processing without a real container or SSH target.
func TestContainerPlaybookAnsibleCheck(t *testing.T) {
	bin, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Skip("Ansible not installed")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "podman")
	if err = os.WriteFile(fake, []byte("#!/bin/sh\nif [ \"$1\" != inspect ]; then echo 'Unexpected mutation' >&2; exit 99; fi\nprintf 'exited 1\\n'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	s := &runbookService{automation: &automationSettings{value: automationConfig{NonSystemd: true}}}
	v := core.Incident{Host: "localhost", Unit: "libpod-conmon-" + strings.Repeat("a", 64) + ".scope", ResponseDecision: &core.ResponseDecision{Need: "required", Source: "ssh-podman"}}
	p, err := extendedRemediation(v, s)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "repair.yml")
	if err = os.WriteFile(file, []byte(p.RepairPlaybook), 0600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(bin, "-i", "localhost,", "-c", "local", "--check", "-e", "ansible_become=false", file)
	command.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "ansible"))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Ansible template/check failed: %v\n%s", err, output)
	}
}

func TestExtendedPolicyPersistsWithoutEnablingAutopilot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s := &automationSettings{path: path}
	if err := s.save(automationConfig{NonSystemd: true, Mode: "observe", Paused: true}); err != nil {
		t.Fatal(err)
	}
	loaded, err := openAutomationSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.get().NonSystemd || loaded.get().Enabled || !loaded.get().Paused {
		t.Fatal("policy persistence or isolation failed")
	}
}
