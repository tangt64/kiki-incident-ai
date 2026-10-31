package main

import (
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNodeRegistrationVerifiedIdentityAndPrivacy(t *testing.T) {
	dir := t.TempDir()
	store, _ := core.Open(filepath.Join(dir, "store.json"))
	store.RegisterNode("lab", "192.0.2.10")
	credentials, _ := openSSHCredentials(filepath.Join(dir, "ssh.json"))
	credential := sshCredential{User: "rocky", Password: "temporary-secret", SudoPassword: "sudo-secret", Port: 2222}
	if err := credentials.save("lab", credential); err != nil {
		t.Fatal(err)
	}
	v := core.NodeReadiness{Address: "192.0.2.10", Port: 2222, SSH: true, Sudo: true, At: time.Now(), CredentialID: readinessIdentity("192.0.2.10", credential, "admin")}
	store.SaveReadiness("lab", v)
	installer := newNodeInstaller(store, credentials, filepath.Join(dir, "jobs.json"))
	mux := http.NewServeMux()
	registerNodeRegistration(mux, store, credentials, installer, "admin")
	get := func(auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/nodes/registrations", nil)
		r.Header.Set("X-Incident-Token", auth)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := get("reader"); w.Code != 403 {
		t.Fatalf("non-admin status %d", w.Code)
	}
	check := func(expected string) {
		t.Helper()
		w := get("admin")
		if strings.Contains(w.Body.String(), credential.Password) || strings.Contains(w.Body.String(), credential.SudoPassword) {
			t.Fatal("password exposed")
		}
		var rows []nodeRegistration
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].Connection != expected || !rows[0].SudoPassword {
			t.Fatalf("registration: %s", w.Body.String())
		}
	}
	check("verified")
	reopened, _ := core.Open(filepath.Join(dir, "store.json"))
	if !readinessMatches(reopened.Readiness()["lab"], "192.0.2.10", credential, "admin") {
		t.Fatal("verification did not survive restart")
	}
	credential.Password = "changed-secret"
	credentials.save("lab", credential)
	check("unverified")
}
