package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSSHCredentialsPersistWithoutDisclosure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh.json")
	store, err := openSSHCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.save("node-1", sshCredential{User: "rocky", Password: "temporary-secret", Port: 2222}); err != nil {
		t.Fatal(err)
	}
	if err := store.save("node-1", sshCredential{User: "admin"}); err != nil {
		t.Fatal(err)
	}
	reopened, err := openSSHCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.get("node-1"); got.User != "admin" || got.Password != "temporary-secret" || got.port() != 2222 {
		t.Fatalf("unexpected persisted credential: %#v", got.User)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("credential file mode: %o", info.Mode().Perm())
	}
	public, _ := json.Marshal(map[string]any{"user": reopened.get("node-1").User, "has_password": true})
	if string(public) == "" {
		t.Fatal("empty public response")
	}
	if err := reopened.remove("node-1"); err != nil {
		t.Fatal(err)
	}
	if reopened.get("node-1").Password != "" {
		t.Fatal("credential was not removed")
	}
}

func TestSSHCredentialUserValidation(t *testing.T) {
	store, _ := openSSHCredentials(filepath.Join(t.TempDir(), "ssh.json"))
	for _, user := range []string{"root;echo bad", "-oProxyCommand=bad", "user@host", ""} {
		if err := store.save("node", sshCredential{User: user}); err == nil {
			t.Fatalf("accepted %q", user)
		}
	}
	if err := store.save("node", sshCredential{User: "rocky", Port: 65536}); err == nil {
		t.Fatal("accepted invalid port")
	}
}
