package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kiki-incident-ai/internal/agent"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

func nfsTestObserver(t *testing.T, kind string) (*serviceObserver, core.ServiceProfile, service.NFSSnapshot) {
	t.Helper()
	o, _ := newPodmanTestObserver(t)
	p := core.ServiceProfile{ID: "shared-storage", Name: "Shared storage", Resource: core.ResourceRef{Host: "node", Kind: kind, Name: "/mnt/share"}, CredentialProfile: "alice", NFS: &core.NFSProfile{Server: "nfs.example.test", ExportPath: "/srv/share", Version: "4.2", RequiredOptions: []string{"rw"}, Permissions: &core.NFSAccessPolicy{User: "alice", Read: true}}}
	if kind == "nfs-export" {
		p.Resource.Name = "/srv/share"
		p.CredentialProfile = "root"
		p.NFS.ExportPath = ""
		p.NFS.Server = "127.0.0.1"
		p.NFS.Clients = []core.NFSExportClient{{Client: "192.0.2.0/24", RequiredOptions: []string{"sync"}}}
		p.NFS.Permissions.User = "root"
	}
	p, err := o.store.SaveServiceProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	actor, uid := "alice", 1001
	if kind == "nfs-export" {
		actor, uid = "root", 0
	}
	entry := service.NFSEntry{Target: p.Resource.Name, MountID: "42", FSType: "nfs4", Server: p.NFS.Server, ExportPath: p.NFS.ExportPath, Client: "192.0.2.0/24", Options: []string{"rw", "hard", "vers=4.2", "proto=tcp"}}
	if kind == "nfs-export" {
		entry.Options = []string{"rw", "sync"}
	}
	s := service.NFSSnapshot{Kind: kind, Path: p.Resource.Name, Actor: actor, ActorUID: uid, Mounts: service.NFSTable{State: "ok", Entries: []service.NFSEntry{entry}}, Config: service.NFSTable{State: "ok", Entries: []service.NFSEntry{entry}}, ActiveExports: service.NFSTable{State: "ok", Entries: []service.NFSEntry{entry}}, NFSD: "active", Versions: []string{"4", "4.1", "4.2"}, Network: []service.NFSNetwork{{Code: "network.nfs_tcp", State: "passed"}}, Permissions: service.NFSPermissions{State: "ok", UID: uid, GID: uid, Mode: "0755", Directory: true, Actor: actor, ActorUID: uid, Read: &yes}}
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) { return json.Marshal(s) }
	return o, p, s
}
func TestNFSRegisteredProfilesReadAsCredentialOrExplicitRoot(t *testing.T) {
	for _, kind := range []string{"nfs-mount", "nfs-export"} {
		t.Run(kind, func(t *testing.T) {
			o, p, s := nfsTestObserver(t, kind)
			calls := 0
			o.remote = func(_ context.Context, address string, c sshCredential, args ...string) ([]byte, error) {
				calls++
				if len(args) != 1 || address != "192.0.2.10" || c.User != p.CredentialProfile || !strings.HasPrefix(args[0], "python3 -c ") {
					t.Error("unexpected collector identity or command")
				}
				req := decodeRecoveryCommand(t, args[0])
				if req["kind"] != kind || req["path"] != p.Resource.Name {
					t.Error(req)
				}
				return json.Marshal(s)
			}
			v, err := o.inspect(context.Background(), p.ID)
			if err != nil || v.State != "normal" || v.ConfigurationState != "valid" || len(v.Findings) == 0 || calls != 1 {
				t.Fatal(v, err, calls)
			}
			if kind == "nfs-export" {
				p.CredentialProfile = "operator"
				p.NFS.ReadAsRoot = true
				p, err = o.store.SaveServiceProfile(p)
				if err != nil {
					t.Fatal(err)
				}
				o.remote = func(_ context.Context, _ string, c sshCredential, args ...string) ([]byte, error) {
					if c.User != "operator" || !strings.HasPrefix(args[0], "sudo -n -H -u root -- python3 -c ") {
						t.Error("explicit root read not honored")
					}
					return json.Marshal(s)
				}
				v, err = o.inspect(context.Background(), p.ID)
				if err != nil || v.State != "normal" || v.Owner != "root" || v.UID == nil || *v.UID != 0 {
					t.Fatal(v, err)
				}
			}
		})
	}
}
func TestNFSMissingCredentialsSSHAndIdentityErrorsRemainUnknown(t *testing.T) {
	for _, issue := range []string{"missing-credential", "ssh-error", "wrong-actor", "wrong-path", "wrong-kind", "cancelled"} {
		t.Run(issue, func(t *testing.T) {
			o, p, s := nfsTestObserver(t, "nfs-mount")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if issue == "missing-credential" {
				p.CredentialProfile = "not-present"
				p, _ = o.store.SaveServiceProfile(p)
			}
			o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
				switch issue {
				case "ssh-error":
					return []byte("secret-output"), errors.New("secret-password")
				case "wrong-actor":
					s.Actor = "root"
					s.ActorUID = 0
				case "wrong-path":
					s.Path = "/other"
				case "wrong-kind":
					s.Kind = "podman-container"
				case "cancelled":
					cancel()
				}
				return json.Marshal(s)
			}
			v, err := o.inspect(ctx, p.ID)
			if err != nil || v.State != "unknown" || v.FunctionalState != "unknown" {
				t.Fatal(v, err)
			}
			b, _ := json.Marshal(v)
			if strings.Contains(string(b), "secret-") {
				t.Fatal(string(b))
			}
		})
	}
}
func TestNFSCollectionCannotPublishAcrossProfileNodeOrCredentialChange(t *testing.T) {
	for _, change := range []string{"profile", "node", "credential"} {
		t.Run(change, func(t *testing.T) {
			o, p, s := nfsTestObserver(t, "nfs-mount")
			o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
				switch change {
				case "profile":
					p.NFS.ExportPath = "/changed"
					_, _ = o.store.SaveServiceProfile(p)
				case "node":
					_ = o.store.RemoveNode("node")
				case "credential":
					_ = o.credentials.saveProfile("alice", sshCredential{User: "alice", Port: 2222})
				}
				return json.Marshal(s)
			}
			if _, err := o.inspect(context.Background(), p.ID); !errors.Is(err, core.ErrStaleServiceObservation) {
				t.Fatal(err)
			}
			if len(o.store.ServiceObservations(p.ID, 10)) != 0 {
				t.Fatal("stale NFS observation persisted")
			}
		})
	}
}
func TestNFSConfigurationAPIReadsOnlyCacheAndScheduledObservationIsOptIn(t *testing.T) {
	o, p, s := nfsTestObserver(t, "nfs-mount")
	var calls atomic.Int32
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		calls.Add(1)
		return json.Marshal(s)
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
	path := "/api/service-profiles/" + p.ID
	w := send("GET", path+"/configuration", "viewer")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"unknown"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	o.runOnce(context.Background())
	if calls.Load() != 0 {
		t.Fatal("NFS upgrade enabled remote queries")
	}
	if w = send("POST", path+"/inspect", "viewer"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w = send("POST", path+"/inspect", "operator"); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	before := calls.Load()
	w = send("GET", path+"/configuration", "viewer")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"valid"`) || calls.Load() != before {
		t.Fatal(w.Code, w.Body.String())
	}
	p.ObservationEnabled = true
	if _, err := o.store.SaveServiceProfile(p); err != nil {
		t.Fatal(err)
	}
	o.runOnce(context.Background())
	if calls.Load() != before+1 {
		t.Fatal(calls.Load())
	}
	w = send("GET", "/api/service-profiles", "viewer")
	if !strings.Contains(w.Body.String(), `"nfs-export"`) || !strings.Contains(w.Body.String(), `"supported_configuration_validators"`) {
		t.Fatal(w.Body.String())
	}
}
func TestNFSConfigurationCacheExpiresWithoutSSH(t *testing.T) {
	o, p, _ := nfsTestObserver(t, "nfs-mount")
	at := time.Now().Add(-4 * time.Minute)
	_, err := o.store.SaveServiceObservation(core.ServiceObservation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), Address: "192.0.2.10", At: at, CompletedAt: at, State: "normal", FunctionalState: "passed", ConfigurationState: "valid"})
	if err != nil {
		t.Fatal(err)
	}
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		t.Error("cache read invoked SSH")
		return nil, nil
	}
	mux := http.NewServeMux()
	registerServiceProfiles(mux, o.store, testAnalysisQueue(t, o.store), o)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/service-profiles/"+p.ID+"/configuration", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"unknown"`) || !strings.Contains(w.Body.String(), `"stale":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if o.store.ServiceObservations(p.ID, 1)[0].ConfigurationState != "valid" {
		t.Fatal("history rewritten")
	}
}
func TestNFSFindingsCannotExecutePodmanOrCreateLegacyRepairIncident(t *testing.T) {
	o, p, s := nfsTestObserver(t, "nfs-mount")
	s.Mounts.Entries = nil
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) { return json.Marshal(s) }
	if _, err := o.inspect(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	m := agent.Manager{Store: o.store, ObserveNode: func(context.Context, core.NodeStatus) agent.NodeObservation { return o.nodeEvidence("node") }}
	if err := m.RunOnce(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if len(o.store.List()) != 0 {
		t.Fatal("NFS evidence became a legacy executable unit")
	}
	recovery := newServiceRecovery(o, nil, true)
	if _, err := recovery.engine.Recover(context.Background(), p.ID); err == nil {
		t.Fatal("NFS observation authorized Podman recovery")
	}
	recovery.engine.RunOnce(context.Background())
	if len(o.store.ServiceRecoveryAttempts(p.ID, 10)) != 0 {
		t.Fatal("NFS observation produced a recovery attempt")
	}
}

func TestNFSExpectedUnmountedDoesNotReleaseApplicationDependency(t *testing.T) {
	for _, mounted := range []bool{true, false} {
		t.Run(map[bool]string{true: "mounted", false: "expected-unmounted"}[mounted], func(t *testing.T) {
			o, p, s := nfsTestObserver(t, "nfs-mount")
			if !mounted {
				p.ExpectedState = "unmounted"
				s.Mounts.Entries = nil
				p, _ = o.store.SaveServiceProfile(p)
			}
			o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) { return json.Marshal(s) }
			v, err := o.inspect(context.Background(), p.ID)
			if err != nil || v.State != "normal" {
				t.Fatal(v, err)
			}
			app, ok := o.store.ServiceProfile("alice-web")
			if !ok {
				t.Fatal("fixture missing app")
			}
			app.Dependencies = []string{p.ID}
			if _, err = o.store.SaveServiceProfile(app); err != nil {
				t.Fatal(err)
			}
			if o.store.ServiceRecoveryView(app.ID).DependenciesReady != mounted {
				t.Fatal("unmounted NFS was treated as functional storage")
			}
		})
	}
}
func TestNFSRuleFindingsReachAsynchronousAnalysisEvidenceWithoutUnitSource(t *testing.T) {
	o, p, s := nfsTestObserver(t, "nfs-mount")
	s.Config.State = "invalid"
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) { return json.Marshal(s) }
	if _, err := o.inspect(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	facts := o.nodeEvidence("node")
	found := false
	for _, e := range facts.Evidence {
		if e.Source == "systemd" {
			t.Fatal("diagnosis became an executable unit")
		}
		found = found || strings.Contains(e.Message, "configuration.syntax")
	}
	if !found {
		t.Fatal("deterministic configuration diagnosis was omitted from model evidence")
	}
}
