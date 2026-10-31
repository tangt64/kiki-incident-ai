package main

import (
	"path/filepath"
	"testing"
)

func TestSSHProfileAssignmentPersistenceAndPerNodeOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh.json")
	store, err := openSSHCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.saveProfile("rocky-lab", sshCredential{User: "rocky", Password: "shared-secret", SudoPassword: "sudo-secret", Port: 2222}); err != nil {
		t.Fatal(err)
	}
	if err := store.applyProfile("rocky-lab", []string{"node-1", "node-2"}, func(host string) bool { return host == "node-1" || host == "node-2" }); err != nil {
		t.Fatal(err)
	}
	if store.get("node-1").Password != "shared-secret" || store.get("node-1").SudoPassword != "sudo-secret" || store.get("node-2").port() != 2222 {
		t.Fatal("profile not effective")
	}
	reopened, err := openSSHCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	assertPrivateSSHFile(t, reopened.profilePath)
	if reopened.profileFor("node-1") != "rocky-lab" || reopened.get("node-1").User != "rocky" {
		t.Fatal("profile assignment not persisted")
	}
	if summary := reopened.profileSummaries()["rocky-lab"]; summary["nodes"] != 2 || summary["has_password"] != true || summary["has_sudo_password"] != true {
		t.Fatalf("unexpected summary: %v", summary)
	}
	if err := reopened.save("node-1", sshCredential{User: "admin", Port: 2200}); err != nil {
		t.Fatal(err)
	}
	if reopened.profileFor("node-1") != "" || reopened.get("node-1").User != "admin" || reopened.get("node-1").Password != "" || reopened.get("node-1").port() != 2200 {
		t.Fatal("individual override failed")
	}
	if err := reopened.removeProfile("rocky-lab"); err == nil {
		t.Fatal("removed assigned profile")
	}
	if err := reopened.remove("node-2"); err != nil {
		t.Fatal(err)
	}
	if err := reopened.removeProfile("rocky-lab"); err != nil {
		t.Fatal(err)
	}
}
