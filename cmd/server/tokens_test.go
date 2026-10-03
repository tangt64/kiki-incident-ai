package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTokenLifecycleAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	r, err := openTokenRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	item, secret, err := r.create("demo browser")
	if err != nil || !strings.HasPrefix(secret, "kia_") || !r.valid(secret) {
		t.Fatalf("create: item=%+v valid=%v err=%v", item, r.valid(secret), err)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), secret) {
		t.Fatal("plaintext token stored on disk")
	}
	r, err = openTokenRegistry(path)
	if err != nil || !r.valid(secret) {
		t.Fatalf("restart lost token: %v", err)
	}
	if err := r.revoke(item.ID); err != nil {
		t.Fatal(err)
	}
	if r.valid(secret) {
		t.Fatal("revoked token remains valid")
	}
}

func TestTokenManagementRequiresRoot(t *testing.T) {
	r, err := openTokenRegistry(filepath.Join(t.TempDir(), "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := r.create("ordinary")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerTokenRoutes(mux, "root-secret", r)
	for _, token := range []string{"", secret} {
		req := httptest.NewRequest("GET", "/api/tokens", nil)
		req.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("token %q got %d", token, w.Code)
		}
	}
	req := httptest.NewRequest("GET", "/api/tokens", nil)
	req.Header.Set("X-Incident-Token", "root-secret")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), secret) {
		t.Fatalf("admin list: %d %s", w.Code, w.Body.String())
	}
}
