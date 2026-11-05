package main

import (
	"context"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDaybreakCVEEnableSchedulesPreviouslyUnscannedNode(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	store.RegisterNode("unscanned", "192.0.2.90")
	d, _ := openDaybreak(filepath.Join(t.TempDir(), "daybreak.json"), store, nil, nil)
	d.disk.Policy = daybreakPolicy{Enabled: true, CVEEnabled: true, IntervalHours: 24}
	d.disk.Results["unscanned"] = securityResult{Host: "unscanned", Address: "192.0.2.90", At: time.Now()}
	if len(d.targets(false)) != 1 {
		t.Fatal("enabling CVE must not wait another day")
	}
	r := d.disk.Results["unscanned"]
	r.CVE = &daybreakCVEScan{State: "error"}
	d.disk.Results["unscanned"] = r
	if len(d.targets(false)) != 0 {
		t.Fatal("failed scan must not retry every minute without interval")
	}
	a := securityResult{CVE: &daybreakCVEScan{State: "complete", DBUpdatedAt: "old", Total: 1}}
	b := securityResult{CVE: &daybreakCVEScan{State: "complete", DBUpdatedAt: "new", Total: 1}}
	if securitySignature(a) != securitySignature(b) {
		t.Fatal("DB refresh alone creates repeated alerts")
	}
}

func TestDaybreakCVEActualLocalReportPipeline(t *testing.T) {
	path := os.Getenv("KIKI_DAYBREAK_REAL_RESULT")
	if path == "" {
		t.Skip("set path to locally verified real Trivy result")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var result struct {
		Passed bool            `json:"passed"`
		Scan   daybreakCVEScan `json:"scan"`
	}
	if json.Unmarshal(b, &result) != nil || !result.Passed || result.Scan.State != "complete" || result.Scan.Total == 0 || result.Scan.PackageCount == 0 {
		t.Fatal("real vulnerability evidence required")
	}
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	store.RegisterNode("alpine-local-fixture", "192.0.2.80")
	creds := &sshCredentialStore{items: map[string]sshCredential{}}
	d, _ := openDaybreak(filepath.Join(t.TempDir(), "daybreak.json"), store, creds, &agentActivityRegistry{store: store, credentials: creds})
	d.disk.Policy.CVEEnabled = true
	d.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		return json.Marshal(map[string]any{"findings": []securityFinding{}, "checks": []securityCheck{}, "cve_scan": result.Scan})
	}
	r := d.scan(context.Background(), core.NodeStatus{Host: "alpine-local-fixture", Address: "192.0.2.80"})
	if r.Error != "" || r.CVE.Total != result.Scan.Total {
		t.Fatal("scan transport normalization lost real evidence")
	}
	d.record(r)
	if len(store.RecentAgentMessages(60)) == 0 {
		t.Fatal("first actual CVE findings not notified")
	}
	mux := http.NewServeMux()
	d.register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/daybreak/results/alpine-local-fixture", nil))
	var got securityResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.CVE.Total != result.Scan.Total || len(got.CVE.Vulnerabilities) != len(result.Scan.Vulnerabilities) {
		t.Fatal("real report storage/API mismatch")
	}
	t.Logf("real Trivy report: %d installed packages, %d package/CVE pairs persisted and returned", got.CVE.PackageCount, got.CVE.Total)
}

func TestDaybreakCVECollectionPersistenceAndSummary(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	store.RegisterNode("cve-node", "192.0.2.71")
	creds := &sshCredentialStore{items: map[string]sshCredential{}}
	activities := &agentActivityRegistry{store: store, credentials: creds}
	path := filepath.Join(t.TempDir(), "daybreak.json")
	d, _ := openDaybreak(path, store, creds, activities)
	d.disk.Policy.CVEEnabled = true
	d.remote = func(ctx context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
		if len(args) != 3 || !strings.Contains(args[2], "DAYBREAK_CVE_ENABLED=True") || !strings.Contains(args[2], "--skip-db-update") {
			t.Fatal("not a fixed CVE scan payload")
		}
		return []byte(`{"findings":[],"checks":[{"name":"설치 패키지 CVE","state":"checked"}],"cve_scan":{"state":"complete","scanner":"trivy","package_count":1,"total":1,"by_severity":{"HIGH":1},"vulnerabilities":[{"cve":"CVE-2026-12345","package":"openssl-libs","installed_version":"3.2.2-6.el9","fixed_version":"1:3.2.2-7.el9_6","severity":"HIGH"}]}}`), nil
	}
	r := d.scan(context.Background(), core.NodeStatus{Host: "cve-node", Address: "192.0.2.71"})
	if r.Error != "" || r.CVE == nil || len(r.CVE.Vulnerabilities) != 1 {
		t.Fatalf("missing CVE %+v", r)
	}
	d.record(r)
	reopened, e := openDaybreak(path, store, creds, activities)
	if e != nil || reopened.disk.Results["cve-node"].CVE.Vulnerabilities[0].FixedVersion != "1:3.2.2-7.el9_6" {
		t.Fatal("CVE evidence lost", e)
	}
	summary := reopened.snapshot(true)
	v := summary["results"].([]securityResult)[0]
	if len(v.CVE.Vulnerabilities) != 0 || v.CVE.Total != 1 {
		t.Fatal("summary must omit detail rows")
	}
	if len(summary["history"].([]securityResult)[0].CVE.Vulnerabilities) != 0 {
		t.Fatal("history exposes full payload")
	}
	mux := http.NewServeMux()
	reopened.register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/daybreak/results/cve-node", nil))
	if !strings.Contains(w.Body.String(), "CVE-2026-12345") {
		t.Fatal("detail endpoint missing CVE")
	}
	if !strings.Contains(reopened.evidence("cve-node CVE"), "CVE-2026-12345") {
		t.Fatal("AI evidence missing CVE")
	}
	if len(reopened.disk.Results["cve-node"].CVE.Vulnerabilities) != 1 {
		t.Fatal("snapshot modified stored evidence")
	}
}
func TestDaybreakCVEPolicyAdminAndDefaultOff(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	path := filepath.Join(t.TempDir(), "daybreak.json")
	d, _ := openDaybreak(path, store, nil, nil)
	if d.disk.Policy.CVEEnabled {
		t.Fatal("CVE enabled without preparation")
	}
	mux := http.NewServeMux()
	d.register(mux)
	for _, role := range []string{"viewer", "operator", "admin"} {
		r := httptest.NewRequest("PUT", "/api/daybreak/policy", strings.NewReader(`{"enabled":false,"cve_enabled":true,"interval_hours":24,"hosts":[]}`))
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		want := 403
		if role == "admin" {
			want = 200
		}
		if w.Code != want {
			t.Fatalf("role %s status %d", role, w.Code)
		}
	}
	reopened, e := openDaybreak(path, store, nil, nil)
	if e != nil || !reopened.disk.Policy.CVEEnabled {
		t.Fatal("policy not persisted", e)
	}
}
func TestDaybreakCVEMissingResultIsNotSuccessful(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	creds := &sshCredentialStore{items: map[string]sshCredential{}}
	d, _ := openDaybreak(filepath.Join(t.TempDir(), "daybreak.json"), store, creds, &agentActivityRegistry{store: store, credentials: creds})
	d.disk.Policy.CVEEnabled = true
	d.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		return []byte(`{"findings":[],"checks":[]}`), nil
	}
	r := d.scan(context.Background(), core.NodeStatus{Host: "missing", Address: "192.0.2.72"})
	if r.CVE == nil || r.CVE.State != "error" {
		t.Fatal("missing CVE claimed successful")
	}
	if securitySignature(r) == securitySignature(securityResult{}) {
		t.Fatal("CVE failure not reflected in change notification")
	}
}

func TestDaybreakCVEReusesStoredSudoChannel(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	creds := &sshCredentialStore{items: map[string]sshCredential{"sudo-node": {User: "operator", SudoPassword: "fixture-sudo-secret"}}}
	d, _ := openDaybreak(filepath.Join(t.TempDir(), "daybreak.json"), store, creds, &agentActivityRegistry{store: store, credentials: creds})
	d.disk.Policy.CVEEnabled = true
	called := false
	d.remote = func(ctx context.Context, address string, c sshCredential, args ...string) ([]byte, error) {
		called = true
		if len(args) != 5 || args[0] != "sudo" || args[1] != "-n" || args[2] != "python3" {
			t.Fatal("stored sudo channel not selected")
		}
		if strings.Contains(strings.Join(args, " "), c.SudoPassword) {
			t.Fatal("sudo secret inserted into command")
		}
		return []byte(`{"findings":[],"checks":[],"cve_scan":{"state":"complete","total":0,"package_count":1}}`), nil
	}
	r := d.scan(context.Background(), core.NodeStatus{Host: "sudo-node", Address: "192.0.2.40"})
	if !called || r.Error != "" || r.CVE == nil || r.CVE.State != "complete" {
		t.Fatal("stored sudo result missing")
	}
}
