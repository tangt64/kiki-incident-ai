package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSHPrivateKeyEncryptedRotationAndRemoval(t *testing.T) {
	t.Setenv(sshKeyEnvironment, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privateKey := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	path := filepath.Join(t.TempDir(), "ssh.json")
	store, err := openSSHCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.save("node01", sshCredential{User: "rocky"}); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := store.savePrivateKey("node01", privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint == "" || store.get("node01").IdentityFile == "" {
		t.Fatal("private key unavailable")
	}
	data, err := os.ReadFile(path + ".keys.enc")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "PRIVATE KEY") || strings.Contains(string(data), privateKey) {
		t.Fatal("private key stored in plaintext")
	}
	assertPrivateSSHFile(t, path+".keys.enc")
	reloaded, err := openSSHCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.get("node01").KeyFingerprint != fingerprint {
		t.Fatal("fingerprint changed after restart")
	}
	if err := reloaded.removePrivateKey("node01"); err != nil {
		t.Fatal(err)
	}
	if reloaded.get("node01").IdentityFile != "" {
		t.Fatal("private key still active")
	}
	if _, err := reloaded.savePrivateKey("node01", "invalid"); err == nil {
		t.Fatal("invalid key accepted")
	}
}

func TestSSHPrivateKeyRequiresEncryptionKey(t *testing.T) {
	t.Setenv(sshKeyEnvironment, "")
	store, err := openSSHCredentials(filepath.Join(t.TempDir(), "ssh.json"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privateKey := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if _, err := store.savePrivateKey("node01", privateKey); err == nil {
		t.Fatal("unencrypted key accepted")
	}
}
