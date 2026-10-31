package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

// This probe runs only inside the disposable, network-none lab client. The
// orchestrator owns fault injection; this test uses the real SSH/collector path.
func TestNFSLocalIntegrationProbe(t *testing.T) {
	if os.Getenv("KIKI_NFS_LOCAL_INTEGRATION") != "1" {
		t.Skip("requires scripts/nfs-local-integration.py disposable lab")
	}
	if _, err := os.Stat("/run/.containerenv"); err != nil {
		t.Fatal("integration probe must run inside the disposable container")
	}
	marker, err := os.ReadFile("/run/kiki-nfs-lab/marker")
	if err != nil || string(marker) != os.Getenv("KIKI_NFS_LAB_TOKEN") || len(marker) != 32 {
		t.Fatal("missing or mismatched disposable lab marker")
	}
	var req struct {
		Scenario string                `json:"scenario"`
		Profile  core.ServiceProfile   `json:"profile"`
		State    string                `json:"state"`
		Function string                `json:"function"`
		Config   string                `json:"configuration"`
		Findings []core.ServiceFinding `json:"findings"`
	}
	data, err := os.ReadFile("/run/kiki-nfs-lab/request.json")
	if err != nil || json.Unmarshal(data, &req) != nil {
		t.Fatal("invalid lab probe request")
	}
	p := req.Profile
	port, user := 2202, "labuser"
	if p.Resource.Kind == "nfs-export" {
		port, user = 2201, "root"
		if p.Resource.Host != "nfs-lab-server" || p.Resource.Name != "/srv/kiki-export" {
			t.Fatal("export target outside disposable lab")
		}
	} else if p.Resource.Kind != "nfs-mount" || p.Resource.Host != "nfs-lab-client" || p.Resource.Name != "/mnt/kiki share" {
		t.Fatal("mount target outside disposable lab")
	}
	if p.NFS == nil || p.NFS.Server != "127.0.0.1" || p.NFS.Port != 2049 || p.CredentialProfile != "lab" || p.NFS.ReadAsRoot {
		t.Fatal("only fixed loopback NFS lab profiles are allowed")
	}
	store, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterNode(p.Resource.Host, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	creds, err := openSSHCredentials(filepath.Join(t.TempDir(), "ssh.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := creds.saveProfile("lab", sshCredential{User: user, Port: port}); err != nil {
		t.Fatal(err)
	}
	p, err = store.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	observer := &serviceObserver{store: store, credentials: creds}
	var diagnosticOutput []byte
	var diagnosticError error
	observer.remote = func(ctx context.Context, address string, credential sshCredential, args ...string) ([]byte, error) {
		diagnosticOutput, diagnosticError = runLiveDemoRemote(ctx, address, credential, args...)
		return diagnosticOutput, diagnosticError
	}
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
	defer cancel()
	v, err := observer.inspect(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	result, _ := json.Marshal(struct {
		Scenario    string                  `json:"scenario"`
		Observation core.ServiceObservation `json:"observation"`
	}{req.Scenario, v})
	fmt.Printf("KIKI_NFS_LAB_RESULT=%s\n", result)
	if v.State != req.State || v.FunctionalState != req.Function || v.ConfigurationState != req.Config || v.Error != "" {
		if v.Error != "" {
			t.Logf("disposable lab SSH/collector response: %s (%v)", diagnosticOutput, diagnosticError)
		}
		t.Errorf("got state/function/config=%s/%s/%s error=%q; want %s/%s/%s", v.State, v.FunctionalState, v.ConfigurationState, v.Error, req.State, req.Function, req.Config)
	}
	for _, want := range req.Findings {
		found := false
		for _, actual := range v.Findings {
			if actual.Code == want.Code && actual.State == want.State {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing finding %s=%s", want.Code, want.State)
		}
	}
	if v.Owner != user || v.UID == nil || (user == "labuser" && *v.UID != 10001) || (user == "root" && *v.UID != 0) {
		t.Error("actual SSH execution identity was not preserved")
	}
}
