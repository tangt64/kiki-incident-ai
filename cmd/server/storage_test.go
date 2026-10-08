package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func testStorage(t *testing.T) *storageService {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := openStorage(path, store)
	if err != nil {
		t.Fatal(err)
	}
	s.measure = func(string) (diskUsage, error) { return diskUsage{Total: 10 << 30, Free: 3 << 30}, nil }
	return s
}
func completedFixture(t *testing.T, s *storageService, name string, old bool) string {
	t.Helper()
	path := filepath.Join(s.root, name)
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	if old {
		at = at.AddDate(0, 0, -9)
	}
	if err := os.WriteFile(filepath.Join(path, ".completed"), []byte(at.UTC().Format(time.RFC3339Nano)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "payload"), []byte("reviewed temporary artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func TestStorageCleanupProtectsActiveUnknownRecentAndOutside(t *testing.T) {
	s := testStorage(t)
	old := completedFixture(t, s, "job-old", true)
	recent := completedFixture(t, s, "job-recent", false)
	active := completedFixture(t, s, "job-active", true)
	s.active[active] = true
	unknown := completedFixture(t, s, "job-crash", true)
	os.Remove(filepath.Join(unknown, ".completed"))
	unowned := completedFixture(t, s, "backup", true)
	outside := filepath.Join(filepath.Dir(s.root), "evidence.json.gz")
	os.WriteFile(outside, []byte("evidence"), 0600)
	first := s.status()
	if len(first["candidates"].([]storageCandidate)) != 1 {
		t.Fatal("protected workspace included", first)
	}
	r, err := s.clean("test-admin", false)
	if err != nil || r.Files != 1 {
		t.Fatal(r, err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("expired completed workspace retained")
	}
	for _, p := range []string{recent, active, unknown, unowned, outside} {
		if _, err := os.Stat(p); err != nil {
			t.Fatal("protected file removed", p)
		}
	}
	if len(s.disk.History) != 2 {
		t.Fatal("missing intent/result audit")
	}
	reopened, err := openStorage(strings.TrimSuffix(s.path, ".storage.json"), s.store)
	if err != nil || len(reopened.disk.History) != 2 {
		t.Fatal("history lost on restart", err)
	}
}
func TestStorageCleanupRefusesLinks(t *testing.T) {
	s := testStorage(t)
	path := completedFixture(t, s, "job-link", true)
	outside := t.TempDir()
	target := filepath.Join(outside, "keep")
	os.WriteFile(target, []byte("keep"), 0600)
	if err := os.Symlink(target, filepath.Join(path, "link")); err != nil {
		t.Skip("symlink privilege unavailable", err)
	}
	r, err := s.clean("test-admin", false)
	if err != nil || r.Files != 0 {
		t.Fatal(r, err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("outside link target removed")
	}
}

func TestStorageCancelledWorkspaceIsProtected(t *testing.T) {
	s := testStorage(t)
	ctx, cancel := context.WithCancel(context.Background())
	dir, done, err := s.workspace("cancelled", ctx)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	done()
	if _, err := os.Stat(dir); err != nil {
		t.Fatal("uncertain remote workspace removed", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".completed")); !os.IsNotExist(err) {
		t.Fatal("cancelled workspace marked complete")
	}
	if len(s.status()["candidates"].([]storageCandidate)) != 0 {
		t.Fatal("cancelled workspace became eligible")
	}
}
func TestStorageCriticalGuardAndAutomaticThreshold(t *testing.T) {
	s := testStorage(t)
	path := completedFixture(t, s, "job-old", true)
	if _, err := s.clean("auto", true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("auto cleaned normal disk")
	}
	s.measure = func(string) (diskUsage, error) { return diskUsage{Total: 10 << 30, Free: 100 << 20}, nil }
	s.checked = time.Time{}
	if err := s.guard(); err == nil {
		t.Fatal("critical disk permitted execution")
	}
	r, err := s.clean("auto", true)
	if err != nil || r.Files != 1 {
		t.Fatal(r, err)
	}
	if !strings.Contains(r.Message, "공간 부족 지속") {
		t.Fatal("cleanup claimed disk recovery", r)
	}
	s.measure = func(string) (diskUsage, error) { return diskUsage{}, errors.New("stat failed") }
	s.checked = time.Time{}
	if err := s.guard(); err == nil {
		t.Fatal("unknown disk permitted execution")
	}
}
func TestStorageAPIPolicyAuthenticationAndPersistence(t *testing.T) {
	s := testStorage(t)
	mux := http.NewServeMux()
	s.register(mux, "root")
	for _, path := range []string{"/api/storage/status", "/api/settings/storage"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 403 {
			t.Fatal("unauthenticated metadata", w.Code)
		}
	}
	p := s.disk.Policy
	p.ExpireOutputs = true
	b, _ := json.Marshal(p)
	req := httptest.NewRequest("PUT", "/api/settings/storage", strings.NewReader(string(b)))
	req.Header.Set("X-Incident-Token", "root")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	reopened, err := openStorage(strings.TrimSuffix(s.path, ".storage.json"), s.store)
	if err != nil || !reopened.disk.Policy.ExpireOutputs {
		t.Fatal("policy lost", err)
	}
	p.JournalEnabled = true
	if err := s.validate(p); err == nil {
		t.Fatal("empty journal allowlist permitted")
	}
}

func TestStorageRemovedNodePolicyDoesNotPreventRestart(t *testing.T) {
	s := testStorage(t)
	// A previously allowed node may be removed while its old policy is on disk.
	s.disk.Policy.JournalEnabled = true
	s.disk.Policy.Hosts = []string{"removed-node"}
	if err := s.saveLocked(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openStorage(strings.TrimSuffix(s.path, ".storage.json"), s.store)
	if err != nil || reopened == nil {
		t.Fatal("stale allowlist prevented server startup", err)
	}
	if err := reopened.validate(reopened.disk.Policy); err == nil {
		t.Fatal("new policy permitted unregistered target")
	}
}
func TestStorageNodeJournalOnlyAndNormalChecksAreQuiet(t *testing.T) {
	s := testStorage(t)
	s.store.RegisterNode("node-1", "192.0.2.1")
	creds, _ := openSSHCredentials(filepath.Join(t.TempDir(), "ssh.json"))
	s.credentials = creds
	s.disk.Policy.JournalEnabled = true
	s.disk.Policy.Hosts = []string{"node-1"}
	calls := 0
	s.remote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		calls++
		script := strings.Join(args, " ")
		if !strings.Contains(script, "--vacuum-time=7d") || strings.Contains(script, "rm -") || strings.Contains(script, "podman") {
			t.Fatal("unsafe cleanup payload", script)
		}
		return []byte(`{"before":{"total_bytes":10000000000,"free_bytes":5000000000},"after":{"total_bytes":10000000000,"free_bytes":5000000000},"state":"observed","errors":[]}`), nil
	}
	if !s.cleanNodes(context.Background()) || calls != 1 || len(s.disk.History) != 0 {
		t.Fatal("normal inspection flooded history")
	}
}
