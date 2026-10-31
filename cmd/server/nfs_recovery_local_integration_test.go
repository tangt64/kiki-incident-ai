package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func TestNFSLocalRecoveryIntegration(t *testing.T) {
	if os.Getenv("KIKI_NFS_LOCAL_INTEGRATION") != "1" {
		t.Skip("requires disposable local NFS lab")
	}
	marker, err := os.ReadFile("/run/kiki-nfs-lab/marker")
	if err != nil || string(marker) != os.Getenv("KIKI_NFS_LAB_TOKEN") || len(marker) != 32 {
		t.Fatal("disposable lab marker required")
	}
	if _, err = os.Stat("/run/.containerenv"); err != nil {
		t.Fatal("container required")
	}
	const target = "/mnt/kiki share"
	version := os.Getenv("KIKI_NFS_LAB_VERSION")
	if version == "" {
		version = "4.2"
	}
	if version != "4.2" && version != "3" {
		t.Fatal("unsupported lab version")
	}
	options := "rw,vers=" + version + ",proto=tcp,hard,timeo=5,retrans=1,actimeo=0"
	exportPath, source, kind := "/", "127.0.0.1:/", "nfs4"
	if version == "3" {
		exportPath = "/srv/kiki-export"
		source = "127.0.0.1:" + exportPath
		kind = "nfs"
		options += ",nolock"
	}
	fstab := source + " /mnt/kiki\\040share " + kind + " " + options + " 0 0\n"
	// All mutations below are fixed local-container fixture operations.
	command := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		out, e := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
		if e != nil {
			t.Fatalf("fixture %s: %s %v", args[0], out, e)
		}
	}
	server := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		out, e := runLiveDemoRemote(ctx, "127.0.0.1", sshCredential{User: "root", Port: 2201}, args...)
		if e != nil {
			t.Fatalf("server fixture: %s %v", out, e)
		}
	}
	var records []map[string]any
	record := func(name string, extra any) {
		records = append(records, map[string]any{"name": name, "passed": true, "detail": extra})
		fmt.Println("PASS RECOVERY " + name)
	}
	store, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterNode("nfs-lab-client", "127.0.0.1")
	creds, err := openSSHCredentials(filepath.Join(t.TempDir(), "ssh.json"))
	if err != nil {
		t.Fatal(err)
	}
	credential := sshCredential{User: "labuser", Port: 2202}
	if err = creds.saveProfile("lab", credential); err != nil {
		t.Fatal(err)
	}
	uid := 10001
	p, err := store.SaveServiceProfile(core.ServiceProfile{ID: "nfs-local-recovery", Name: "Disposable missing-mount recovery", Resource: core.ResourceRef{Host: "nfs-lab-client", Kind: "nfs-mount", Name: target}, CredentialProfile: "lab", Mode: "autonomous", Manager: "direct", ObservationEnabled: true, ExpectedState: "mounted",
		NFS:      &core.NFSProfile{Server: "127.0.0.1", ExportPath: exportPath, Version: version, RequiredOptions: []string{"rw", "hard"}, Permissions: &core.NFSAccessPolicy{User: "labuser", UID: &uid, GID: &uid, Mode: "0770", Read: true, Write: true, Execute: true}, MountRecovery: &core.NFSMountRecoveryPolicy{UseSudo: true, Options: strings.Split(options, ","), TimeoutSeconds: 5}},
		Recovery: core.RecoveryPolicy{Enabled: true, AllowedActions: []string{"mount"}, FailureThreshold: 3, CooldownSeconds: 5, MaxAttempts: 2, VerifyTimeoutSeconds: 6, VerifyIntervalSeconds: 1}})
	if err != nil {
		t.Fatal(err)
	}
	observer := &serviceObserver{store: store, credentials: creds}
	auto, err := openAutomationSettings(filepath.Join(t.TempDir(), "automation.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = auto.save(automationConfig{Enabled: true, Mode: "autonomous", Hosts: []string{"nfs-lab-client"}, PolicyVersion: "local-only", PolicyApprovedBy: "lab-admin", PolicyApprovedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	runtime := newServiceRecovery(observer, auto, true)
	provider := runtime.engine.Providers["nfs-mount"].(*nfsMountRecoveryProvider)
	executions := 0
	provider.remote = func(ctx context.Context, address string, c sshCredential, args ...string) ([]byte, error) {
		executions++
		if address != "127.0.0.1" || c != credential || len(args) != 1 || !strings.HasPrefix(args[0], "sudo -n -H -u root -- python3 -c ") {
			t.Fatal("execution escaped fixed lab SSH target")
		}
		out, e := runLiveDemoRemote(ctx, address, c, args...)
		if e != nil || !bytes.Contains(out, []byte(`"command_succeeded":true`)) {
			t.Logf("lab mount acknowledgement: %s (%v)", out, e)
		}
		return out, e
	}
	inspect := func() core.ServiceObservation {
		t.Helper()
		v, e := observer.inspect(context.Background(), p.ID)
		if e != nil || v.Error != "" {
			t.Fatalf("inspect: %+v %v", v, e)
		}
		return v
	}
	watch3 := func() {
		for i := 0; i < 3; i++ {
			inspect()
		}
	}
	approve := func() {
		t.Helper()
		v := store.ServiceRecoveryView(p.ID)
		body, _ := json.Marshal(map[string]any{"profile_version": p.Version, "observation_id": v.Observation.ID, "ttl_seconds": 600})
		mux := http.NewServeMux()
		registerServiceRecovery(mux, runtime)
		r := httptest.NewRequest("POST", "/api/service-profiles/"+p.ID+"/recovery/approve", bytes.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{ID: "lab-admin", Label: "Local admin", Role: "admin"}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("approve API: %d %s", w.Code, w.Body.String())
		}
	}
	blocked := func(name, contains string) {
		t.Helper()
		before := executions
		_, e := runtime.engine.Recover(context.Background(), p.ID)
		if e == nil || !strings.Contains(e.Error(), contains) || executions != before {
			t.Fatalf("%s: %v execution delta=%d", name, e, executions-before)
		}
		record(name, e.Error())
	}
	if v := inspect(); v.State != "normal" || v.RecoveryScopeID == "" {
		t.Fatalf("healthy mount scope missing: %+v", v)
	}
	approve()
	record("healthy-mount-approval", store.ServiceRecoveryView(p.ID).Grant.InstanceID)
	command("umount", target)
	if v := inspect(); !v.MountRecoveryReady {
		t.Fatalf("missing mount not ready: %+v", v)
	}
	blocked("failure-threshold", "threshold")
	inspect()
	inspect()
	store.RevokeServiceRecovery(p.ID, "local-admin")
	blocked("revoked-approval", "approval")
	approve()
	runtime.engine.RunOnce(context.Background())
	attempts := store.ServiceRecoveryAttempts(p.ID, 10)
	if len(attempts) != 1 || attempts[0].State != "verified" || !attempts[0].CommandSucceeded || len(attempts[0].VerificationIDs) != 2 || executions != 1 {
		t.Fatalf("scheduled recovery: %+v", attempts)
	}
	record("scheduled-missing-mount-recovery", attempts[0])
	command("runuser", "-u", "labuser", "--", "python3", "-c", `from pathlib import Path;p=Path('/mnt/kiki share/recovered-io');p.write_text('verified');assert p.read_text()=='verified';p.unlink()`)
	record("application-io-after-recovery", nil)
	command("umount", target)
	watch3()
	blocked("cooldown", "cooldown")
	if delay := time.Until(store.ServiceRecoveryView(p.ID).Budget.LastAttemptAt.Add(5200 * time.Millisecond)); delay > 0 {
		time.Sleep(delay)
	}
	server("chmod", "0550", "/srv/kiki-export")
	defer server("chmod", "0770", "/srv/kiki-export")
	a, e := runtime.engine.Recover(context.Background(), p.ID)
	if e == nil || a.State == "verified" || !a.CommandSucceeded || executions != 2 {
		t.Fatalf("permission verification failure: %+v %v", a, e)
	}
	record("mounted-but-permission-verification-failed", a)
	server("chmod", "0770", "/srv/kiki-export")
	if v := inspect(); v.State != "normal" {
		t.Fatalf("permissions did not restore: %+v", v)
	}
	command("umount", target)
	watch3()
	blocked("retry-limit", "limit")
	if err = os.WriteFile("/etc/fstab", []byte(strings.Replace(fstab, source+" ", "127.0.0.1:/wrong ", 1)), 0644); err != nil {
		t.Fatal(err)
	}
	if v := inspect(); v.MountRecoveryReady || v.ConfigurationState != "drift" {
		t.Fatalf("invalid fstab released mount: %+v", v)
	}
	blocked("fstab-drift", "allowed recovery action")
	os.WriteFile("/etc/fstab", []byte(fstab), 0644)
	markerPath := filepath.Join(target, "local-data")
	os.WriteFile(markerPath, []byte("must-not-hide"), 0644)
	if v := inspect(); v.MountRecoveryReady {
		t.Fatal("nonempty directory released recovery")
	}
	blocked("nonempty-directory", "allowed recovery action")
	if data, _ := os.ReadFile(markerPath); string(data) != "must-not-hide" {
		t.Fatal("local data changed")
	}
	os.Remove(markerPath)
	command("mount", "-t", "tmpfs", "tmpfs", target)
	if v := inspect(); v.RuntimeState != "wrong_source" || v.MountRecoveryReady {
		t.Fatal("wrong filesystem released recovery")
	}
	blocked("occupied-target", "allowed recovery action")
	command("umount", target)
	command("nft", "-f", "/run/kiki-nfs-lab/drop.nft")
	if v := inspect(); v.MountRecoveryReady {
		t.Fatal("network partition released recovery")
	}
	blocked("network-drop", "allowed recovery action")
	command("nft", "delete", "table", "inet", "kiki_nfs_it")
	// A new policy revision still retains the spent resource retry budget.
	p.Name = "Changed display name"
	p, err = store.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	if store.ServiceRecoveryView(p.ID).Budget.Attempts != 2 {
		t.Fatal("profile revision reset retry budget")
	}
	record("retry-budget-persists-across-profile-edit", store.ServiceRecoveryView(p.ID).Budget.Attempts)
	// Restore the disposable fixture for the diagnostic regression scenarios.
	command("mount", "-t", kind, "-o", options, source, target)
	if v := inspect(); v.State != "normal" {
		t.Fatalf("final recovery fixture: %+v", v)
	}
	result, _ := json.Marshal(map[string]any{"checks": records, "executions": executions, "attempts": store.ServiceRecoveryAttempts(p.ID, 10), "final_observation": store.ServiceRecoveryView(p.ID).Observation})
	fmt.Printf("KIKI_NFS_RECOVERY_RESULT=%s\n", result)
}
