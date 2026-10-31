package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kiki-incident-ai/internal/agent"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

func newPodmanTestObserver(t *testing.T) (*serviceObserver, core.ServiceProfile) {
	t.Helper()
	s, err := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RegisterNode("node", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	creds, err := openSSHCredentials(filepath.Join(t.TempDir(), "ssh.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{"alice", "bob", "root", "operator"} {
		if err = creds.saveProfile(user, sshCredential{User: user}); err != nil {
			t.Fatal(err)
		}
	}
	p, err := s.SaveServiceProfile(core.ServiceProfile{ID: "alice-web", Name: "Generic web", CredentialProfile: "alice", Resource: core.ResourceRef{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "alice"}})
	if err != nil {
		t.Fatal(err)
	}
	o := &serviceObserver{store: s, credentials: creds}
	o.remote = func(_ context.Context, _ string, c sshCredential, _ ...string) ([]byte, error) {
		return json.Marshal(podmanTestSnapshot(c.User))
	}
	return o, p
}
func podmanTestSnapshot(owner string) service.PodmanSnapshot {
	uid := 1001
	if owner == "root" {
		uid = 0
	}
	if owner == "bob" {
		uid = 1002
	}
	return service.PodmanSnapshot{Owner: owner, UID: uid, Rootless: uid != 0, RuntimeVerified: true, ContainerID: strings.Repeat("a", 64), Name: "web", Status: "running", StartedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}
func TestPodmanOwnerCredentialsAndReadOnlyCommand(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	users := []string{}
	o.remote = func(_ context.Context, address string, c sshCredential, args ...string) ([]byte, error) {
		if address != "192.0.2.10" || len(args) != 1 {
			t.Error(address, args)
		}
		users = append(users, c.User)
		if !strings.HasPrefix(args[0], "python3 -c '") || strings.HasPrefix(args[0], "sudo") {
			t.Error("rootless account switching", args[0])
		}
		return json.Marshal(podmanTestSnapshot(c.User))
	}
	first, err := o.inspect(context.Background(), p.ID)
	if err != nil || first.Owner != "alice" || first.State != "normal" {
		t.Fatal(first, err)
	}
	p.ID = "bob-web"
	p.CredentialProfile = "bob"
	p.Resource.Owner = "bob"
	p, err = o.store.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	second, err := o.inspect(context.Background(), p.ID)
	if err != nil || second.Owner != "bob" || second.ResourceKey == first.ResourceKey {
		t.Fatal(second, err)
	}
	if strings.Join(users, ",") != "alice,bob" {
		t.Fatal(users)
	}
	p.CredentialProfile = "alice"
	p, err = o.store.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	v, err := o.inspect(context.Background(), p.ID)
	if err != nil || v.State != "unknown" || len(users) != 2 {
		t.Fatal(v, err, users)
	}
	p.CredentialProfile = "does-not-exist"
	p, err = o.store.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	v, err = o.inspect(context.Background(), p.ID)
	if err != nil || v.State != "unknown" || len(users) != 2 {
		t.Fatal(v, err, users)
	}
}
func TestPodmanRootfulUsesExplicitRootIdentity(t *testing.T) {
	for _, user := range []string{"root", "operator"} {
		t.Run(user, func(t *testing.T) {
			o, p := newPodmanTestObserver(t)
			p.CredentialProfile = user
			p.Resource.Mode = "rootful"
			p.Resource.Owner = "root"
			p, err := o.store.SaveServiceProfile(p)
			if err != nil {
				t.Fatal(err)
			}
			o.remote = func(_ context.Context, _ string, c sshCredential, args ...string) ([]byte, error) {
				prefix := "python3 -c "
				if user != "root" {
					prefix = "sudo -n -H -u root -- python3 -c "
				}
				if c.User != user || !strings.HasPrefix(args[0], prefix) {
					t.Error(c.User, args[0])
				}
				return json.Marshal(podmanTestSnapshot("root"))
			}
			v, err := o.inspect(context.Background(), p.ID)
			if err != nil || v.State != "normal" || v.UID == nil || *v.UID != 0 {
				t.Fatal(v, err)
			}
		})
	}
}
func TestPodmanSSHFailureIsUnknownAndDoesNotLeakOutput(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		return []byte("secret-credential"), errors.New("secret-credential")
	}
	v, err := o.inspect(context.Background(), p.ID)
	if err != nil || v.State != "unknown" || v.RuntimeVerified {
		t.Fatal(v, err)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "secret-credential") {
		t.Fatal(string(b))
	}
}
func TestPodmanReplacementInvalidatesFunctionalResult(t *testing.T) {
	for _, change := range []string{"id", "uid", "mode", "state", "restart"} {
		t.Run(change, func(t *testing.T) {
			o, p := newPodmanTestObserver(t)
			p.Checks = []core.ServiceCheck{{Kind: "http", From: "controller", Address: "http://127.0.0.1:8080/health"}}
			p, err := o.store.SaveServiceProfile(p)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
				calls++
				v := podmanTestSnapshot("alice")
				if calls == 2 {
					switch change {
					case "id":
						v.ContainerID = strings.Repeat("b", 64)
					case "uid":
						v.UID++
					case "mode":
						v.Rootless = false
					case "state":
						v.Status = "exited"
					case "restart":
						v.StartedAt = v.StartedAt.Add(time.Second)
					}
				}
				return json.Marshal(v)
			}
			o.probe = func(context.Context, core.ServiceCheck) core.ServiceCheckResult {
				return core.ServiceCheckResult{State: "passed"}
			}
			v, err := o.inspect(context.Background(), p.ID)
			if err != nil || v.State != "unknown" || v.FunctionalState != "unknown" || calls != 2 {
				t.Fatal(v, err, calls)
			}
		})
	}
}
func TestPodmanRejectsProfileAndNodeChangesDuringCollection(t *testing.T) {
	for _, change := range []string{"profile", "address", "remove", "credential"} {
		t.Run(change, func(t *testing.T) {
			o, p := newPodmanTestObserver(t)
			o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
				switch change {
				case "profile":
					p.Name = "New revision"
					_, _ = o.store.SaveServiceProfile(p)
				case "address":
					_ = o.store.RemoveNode("node")
					_, _ = o.store.RegisterNode("node", "192.0.2.11")
				case "remove":
					_ = o.store.RemoveNode("node")
				case "credential":
					_ = o.credentials.saveProfile("alice", sshCredential{User: "alice", Port: 2222})
				}
				return json.Marshal(podmanTestSnapshot("alice"))
			}
			if _, err := o.inspect(context.Background(), p.ID); !errors.Is(err, core.ErrStaleServiceObservation) {
				t.Fatal(err)
			}
			if len(o.store.ServiceObservations("", 10)) != 0 {
				t.Fatal("obsolete observation saved")
			}
		})
	}
}
func TestPodmanObservationAPIReadsCacheAndRequiresOperator(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	var calls atomic.Int32
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		calls.Add(1)
		return json.Marshal(podmanTestSnapshot("alice"))
	}
	mux := http.NewServeMux()
	registerServiceProfiles(mux, o.store, testAnalysisQueue(t, o.store), o)
	send := func(method, path, role string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: role}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/api/service-profiles", "/api/service-profiles/" + p.ID + "/observations", "/api/service-observer"} {
		if w := send("GET", path, "viewer"); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if w := send("POST", "/api/service-profiles/"+p.ID+"/inspect", "viewer"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if calls.Load() != 0 {
		t.Fatal("cache reads invoked SSH")
	}
	if w := send("POST", "/api/service-profiles/"+p.ID+"/inspect", "operator"); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
	o.runOnce(context.Background())
	if calls.Load() != 1 {
		t.Fatal("default profile scheduled unexpectedly")
	}
	p.ObservationEnabled = true
	if _, err := o.store.SaveServiceProfile(p); err != nil {
		t.Fatal(err)
	}
	o.runOnce(context.Background())
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}
func TestPodmanResourceGateAndCancellation(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	started := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o.remote = func(ctx context.Context, _ string, _ sshCredential, _ ...string) ([]byte, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	done := make(chan error, 1)
	go func() { _, err := o.inspect(ctx, p.ID); done <- err }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("collector did not start")
	}
	if _, err := o.inspect(context.Background(), p.ID); err == nil {
		t.Fatal("duplicate resource accepted")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation blocked")
	}
	if v := o.store.ServiceObservations(p.ID, 1)[0]; v.State != "unknown" {
		t.Fatal(v)
	}
}
func TestPodmanFailureCannotCreateLegacyRepairIncident(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		v := podmanTestSnapshot("alice")
		v.Status = "exited"
		return json.Marshal(v)
	}
	if _, err := o.inspect(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	m := agent.Manager{Store: o.store, ObserveNode: func(context.Context, core.NodeStatus) agent.NodeObservation { return o.nodeEvidence("node") }}
	if err := m.RunOnce(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if len(o.store.List()) != 0 {
		t.Fatal("service evidence created a legacy repair incident", o.store.List())
	}
	checks := o.store.Inspections("node", 1)
	if len(checks) != 1 || checks[0].ServiceState != "critical" || checks[0].Status != "critical" {
		t.Fatal(checks)
	}
	for _, e := range checks[0].Evidence {
		if e.Source == "systemd" {
			t.Fatal(e)
		}
	}
}

func TestPodmanScheduledRoundIsBoundedAndRotatesProfiles(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	if err := o.store.DeleteServiceProfile(p.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		q := p
		q.ID = fmt.Sprintf("web-%d", i)
		q.Resource.Name = q.ID
		q.ObservationEnabled = true
		if _, err := o.store.SaveServiceProfile(q); err != nil {
			t.Fatal(err)
		}
	}
	var active, peak, calls atomic.Int32
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		calls.Add(1)
		time.Sleep(5 * time.Millisecond)
		return nil, errors.New("mock unreachable")
	}
	o.runOnce(context.Background())
	if calls.Load() != 8 || peak.Load() > 2 {
		t.Fatal(calls.Load(), peak.Load())
	}
	o.runOnce(context.Background())
	if calls.Load() != 16 || peak.Load() > 2 {
		t.Fatal(calls.Load(), peak.Load())
	}
	seen := map[string]bool{}
	for _, v := range o.store.ServiceObservations("", 100) {
		seen[v.ProfileID] = true
	}
	if len(seen) != 10 {
		t.Fatal("profiles starved", seen)
	}
}
