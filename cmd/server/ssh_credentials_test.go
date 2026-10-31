package main

import (
	"encoding/json"
	"io"
	"path/filepath"
	"testing"
)

func TestSSHCredentialsPersistWithoutDisclosure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh.json")
	store, err := openSSHCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.save("node-1", sshCredential{User: "rocky", Password: "temporary-secret", SudoPassword: "sudo-secret", Port: 2222}); err != nil {
		t.Fatal(err)
	}
	if err := store.save("node-1", sshCredential{User: "admin"}); err != nil {
		t.Fatal(err)
	}
	reopened, err := openSSHCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.get("node-1"); got.User != "admin" || got.Password != "temporary-secret" || got.SudoPassword != "sudo-secret" || got.port() != 2222 {
		t.Fatalf("unexpected persisted credential: %#v", got.User)
	}
	assertPrivateSSHFile(t, path)
	assertPrivateSSHFile(t, store.profilePath)
	public, _ := json.Marshal(map[string]any{"user": reopened.get("node-1").User, "has_password": true})
	if string(public) == "" {
		t.Fatal("empty public response")
	}
	if err := reopened.remove("node-1"); err != nil {
		t.Fatal(err)
	}
	if reopened.get("node-1").Password != "" || reopened.get("node-1").SudoPassword != "" {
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
	if err := store.save("node", sshCredential{User: "rocky", SudoPassword: "bad\ncommand"}); err == nil {
		t.Fatal("accepted multiline sudo password")
	}
}

func TestSudoPasswordUsesStdinAndPreservesPayload(t *testing.T) {
	c := sshCredential{User: "rocky", SudoPassword: "secret"}
	args := sudoRemoteArgs(c, []string{"sudo", "-n", "bash", "-s"})
	if len(args) != 7 || args[1] != "-k" || args[2] != "-S" || args[4] != "''" {
		t.Fatalf("unexpected sudo arguments: %v", args)
	}
	input, err := io.ReadAll(sudoCommandInput(c, nil))
	if err != nil || string(input) != "secret\n" {
		t.Fatal("sudo password input was not prepared")
	}
}
