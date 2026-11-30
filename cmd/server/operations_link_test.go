package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/agent"
	"kiki-incident-ai/internal/analysis"
	"kiki-incident-ai/internal/codegen"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
	"kiki-incident-ai/internal/knowledge"
)

func TestMuseumCompletionSurvivesWriteFailure(t *testing.T) {
	for _, restart := range []bool{false, true} {
		name := "retry"
		if restart {
			name = "restart"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := core.Open(filepath.Join(dir, "core.json"))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "museum.json")
			creds := &sshCredentialStore{}
			s, err := openMuseum(path, store, creds, nil)
			if err != nil {
				t.Fatal(err)
			}
			job := museumJob{ID: museumID(), Fingerprint: "approved-fingerprint", Status: "executing", UpdatedAt: time.Now().Add(-time.Minute)}
			s.data.Jobs = []museumJob{job}
			if err := s.write(s.data); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path, path+".backup"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			result := museumCompletion{Fingerprint: job.Fingerprint, Status: "succeeded", FinishedAt: time.Now().UTC(), Output: "isolated execution completed"}
			s.finishJob(job, result)
			if visible := s.visibleJobLocked(s.data.Jobs[0]); visible.Status != "result_pending" || strings.Contains(visible.Output, result.Output) {
				t.Fatalf("result failure state: %+v", visible)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".backup", path); err != nil {
				t.Fatal(err)
			}
			if restart {
				s, err = openMuseum(path, store, creds, nil)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				s.retryCompletions()
			}
			if got := s.data.Jobs[0]; got.Status != "succeeded" || got.Output != result.Output {
				t.Fatalf("completion was not restored: %+v", got)
			}
			if _, err := os.Stat(s.completionPath(job.ID)); !os.IsNotExist(err) {
				t.Fatalf("committed result still staged: %v", err)
			}
		})
	}
}

func TestLocalModelHealthSeparatesConnectionInferenceAndQueue(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/health" {
			t.Errorf("unexpected health probe: %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(503)
		w.Write([]byte(`{"error":{"message":"Loading model"}}`))
	}))
	settings := &llmSettings{value: llmConfig{URL: remote.URL + "/v1/chat/completions", Model: "test"}}
	settings.probe(context.Background())
	now := time.Now().UTC()
	status := agent.Status{AnalysisQueue: analysis.Status{Capacity: 2, Queued: 2, Running: 1}, OldestAIStartedAt: now.Add(-20 * time.Second), LastAISuccess: &now}
	got := settings.modelHealth(status)
	if got.Connection != "starting" || got.Inference != "slow" || got.Queue != "saturated" || got.LastSuccess == nil {
		t.Fatalf("states were conflated: %+v", got)
	}
	remote.Close()
	settings.probe(context.Background())
	if got := settings.modelHealth(status); got.Connection != "unreachable" {
		t.Fatalf("dial failure not distinguished: %+v", got)
	}
}

func TestMuseumIncidentRecommendationAndVerifiedKnowledge(t *testing.T) {
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "core.json"))
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.RegisterNode("museum-fixture", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	incident, err := store.RecordServiceFailure(node.Host, "fixture.service", core.Evidence{EventID: "fixture-evidence", Time: now, Source: "systemd", Message: "fixture failed"})
	if err != nil {
		t.Fatal(err)
	}
	dedicatedKey := filepath.Join(dir, "fixture-ssh")
	if err := os.WriteFile(dedicatedKey, []byte("fixture only"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INCIDENT_MUSEUM_DEFAULT_IDENTITY_FILE", dedicatedKey)
	creds := &sshCredentialStore{items: map[string]sshCredential{node.Host: {User: "fixture", Port: 2233}}}
	s, err := openMuseum(filepath.Join(dir, "museum.json"), store, creds, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.importVersion("", "fixture book", "", "shell", "check.sh", "test", "tester", []codegen.ProjectFile{{Path: "check.sh", Content: "#!/bin/sh\nprintf fixture\n"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	s.data.Assets[0].Versions[0].Published = true
	s.data.Inventories = []museumInventory{{ID: "inventory", Name: "fixture", NodeIDs: []string{node.ID}}}
	s.data.Templates = []museumTemplate{{ID: "template", Name: "fixture", AssetID: a.ID, AssetVersion: 1, InventoryID: "inventory", Workspace: "fixture", RecoveryUnit: incident.Unit}}
	snap, err := s.snapshot(s.data, "template")
	if err != nil {
		t.Fatal(err)
	}
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": `{"template_id":"template","reason":"같은 서비스의 장애 근거","evidence_id":"fixture-evidence"}`}}}})
	}))
	defer model.Close()
	candidates, _ := s.incidentContext(incident.ID)
	recommendation, err := recommendMuseum(context.Background(), investigator.Client{Endpoint: model.URL + "/v1/chat/completions", Model: "fixture"}, incident, candidates)
	if err != nil || recommendation.Template != "template" {
		t.Fatalf("recommendation=%+v: %v", recommendation, err)
	}
	if _, err := s.museumIncident(incident.ID, "", museumSnapshot{}); err == nil {
		t.Fatal("template with no approved host was accepted")
	}
	tofu := snap
	tofu.Asset.Engine = "opentofu"
	if _, err := s.museumIncident(incident.ID, "", tofu); err == nil {
		t.Fatal("unrelated OpenTofu job could be linked to a Linux service")
	}
	var calls []string
	s.runbooks = &runbookService{store: store, credentials: creds}
	s.knownHosts = filepath.Join(dir, "dedicated_known_hosts")
	if err := os.WriteFile(s.knownHosts, []byte("fixture only"), 0600); err != nil {
		t.Fatal(err)
	}
	snap, err = s.snapshot(s.data, "template")
	if err != nil {
		t.Fatal(err)
	}
	state, invocation := "failed", strings.Repeat("a", 32)
	s.observeRemote = func(_ context.Context, target museumTarget, cred sshCredential, trust string, args ...string) ([]byte, error) {
		if target.Address != node.Address || cred.IdentityFile != dedicatedKey || target.Port != 2233 || trust != s.knownHosts {
			t.Fatal("recovery did not reuse the pinned Museum SSH endpoint and trust")
		}
		command := strings.Join(args, " ")
		calls = append(calls, command)
		if strings.Contains(command, "InvocationID") {
			return []byte("Id=fixture.service\nLoadState=loaded\nActiveState=" + state + "\nInvocationID=" + invocation + "\n"), nil
		}
		if args[0] == "systemctl" {
			return []byte(state), nil
		}
		return []byte("observed journal"), nil
	}
	job := museumJob{ID: museumID(), IncidentID: incident.ID, IncidentUnit: incident.Unit, TemplateID: "template", Fingerprint: snap.Fingerprint, Snapshot: snap, Status: "executing", ApprovedBy: "manager", UpdatedAt: now}
	s.data.Jobs = []museumJob{job}
	s.invoke = func(context.Context, museumJob, string) (string, int, []museumPlanChange, error) {
		state, invocation = "active", strings.Repeat("b", 32)
		return "executed test action", 0, nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.busy <- struct{}{}
	s.perform(ctx, cancel, job, "execute")
	job = s.data.Jobs[0]
	if job.Status != "succeeded" || job.RecoveryBefore == nil || job.RecoveryAfter == nil || len(calls) != 2 {
		t.Fatalf("pre/post proof not saved: %+v, reads=%v", job, calls)
	}
	later := incident
	later.LastSeen = later.LastSeen.Add(time.Second)
	if job.provesMuseumRecovery(later, *job.RecoveryAfter) {
		t.Fatal("previous job got recovery credit for newer evidence")
	}
	invocation = strings.Repeat("c", 32)
	mux := http.NewServeMux()
	s.registerIncidentRoutes(mux)
	r := httptest.NewRequest("POST", "/api/museum/jobs/"+job.ID+"/verify", strings.NewReader("{}"))
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{ID: "operator", Role: "operator"}))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"linked":false`) {
		t.Fatalf("later service invocation got recovery credit: %d %s", w.Code, w.Body.String())
	}
	invocation = job.RecoveryAfter.Invocation
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"linked":true`) || len(calls) != 10 {
		t.Fatalf("verify: %d %s reads=%v", w.Code, w.Body.String(), calls)
	}
	saved, _ := store.Get(incident.ID)
	if saved.VerifiedAt == nil || saved.Status != "resolved" || core.RAGKnowledgeIndex(saved) < 0 || len(knowledge.Documents([]core.Incident{saved})) == 0 {
		t.Fatalf("verified knowledge not linked: %+v", saved)
	}
	if proof := s.recordedMuseumRecovery(job); proof == nil || !proof.At.Equal(*saved.VerifiedAt) {
		t.Fatal("verification not available after reopening the job")
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 200 || len(calls) != 10 {
		t.Fatalf("retry executed remote calls: %d %v", w.Code, calls)
	}
}

func TestClusterDiagnosticsAttachReadOnlyEvidence(t *testing.T) {
	var cloud *httptest.Server
	cloud = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/default/events":
			if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer kube-fixture" || r.URL.Query().Get("limit") != "50" {
				t.Errorf("bad Event read: %s %s", r.Method, r.URL)
			}
			if r.URL.Query().Get("continue") == "" {
				w.Write([]byte(`{"metadata":{"continue":"next-page"},"items":[]}`))
			} else {
				w.Write([]byte(`{"items":[{"involvedObject":{"name":"web-1","kind":"Pod"},"type":"Warning","reason":"FailedScheduling","message":"do not retain event message","lastTimestamp":"2026-11-30T00:00:00Z"}]}`))
			}
		case "/apis/apps/v1/namespaces/default/deployments/web":
			if r.Method != "GET" {
				t.Errorf("unexpected deployment method %s", r.Method)
			}
			w.Write([]byte(`{"metadata":{"generation":3},"spec":{"replicas":2},"status":{"observedGeneration":2,"readyReplicas":1,"availableReplicas":1}}`))
		case "/v3/auth/tokens":
			if r.Method != "POST" {
				t.Errorf("unexpected Keystone method %s", r.Method)
			}
			w.Header().Set("X-Subject-Token", "compute-token")
			w.Write([]byte(`{"token":{"catalog":[{"type":"compute","endpoints":[{"interface":"public","url":"` + cloud.URL + `/v2.1"}]}]}}`))
		case "/v2.1/servers/vm-one":
			if r.Method != "GET" || r.Header.Get("X-Auth-Token") != "compute-token" {
				t.Errorf("bad VM read: %s", r.Method)
			}
			w.Write([]byte(`{"server":{"id":"vm-one","name":"fixture vm","status":"ERROR","OS-EXT-SRV-ATTR:host":"compute-one"}}`))
		case "/v2.1/os-services":
			if r.Method != "GET" || r.URL.Query().Get("host") != "compute-one" || r.URL.Query().Get("binary") != "nova-compute" {
				t.Errorf("bad Compute service read: %s %s", r.Method, r.URL)
			}
			w.Write([]byte(`{"services":[{"host":"compute-one","binary":"nova-compute","state":"down","status":"enabled"},{"host":"unrelated","binary":"nova-compute","state":"up","status":"enabled"}]}`))
		default:
			t.Errorf("unexpected request %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	defer cloud.Close()
	dir := t.TempDir()
	store, err := core.Open(filepath.Join(dir, "core.json"))
	if err != nil {
		t.Fatal(err)
	}
	clusters := &clusterRegistry{items: []cloudCluster{
		{ID: "kube", Name: "kube test", Provider: "kubernetes", Endpoint: cloud.URL, Token: "kube-fixture"},
		{ID: "os", Name: "openstack test", Provider: "openstack", Endpoint: cloud.URL, Interface: "public", AuthMethod: "application_credential"},
	}}
	mux := http.NewServeMux()
	clusters.registerDiagnostics(mux, store)
	registry, _ := openTokenRegistry(filepath.Join(dir, "tokens.json"))
	_, operator, _ := registry.createWithPolicy("operator", "operator", nil)
	_, viewer, _ := registry.createWithPolicy("viewer", "viewer", nil)
	handler := apiAccess("admin", registry, mux)
	send := func(method, path, body, token string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	kubeURL := "/api/clusters/kube/diagnostics"
	payload := `{"namespace":"default","deployment":"web"}`
	if w := send("GET", kubeURL+"?namespace=default&deployment=web", "", viewer); w.Code != 200 || !strings.Contains(w.Body.String(), "FailedScheduling") || !strings.Contains(w.Body.String(), "반영 대기") || len(store.List()) != 0 {
		t.Fatalf("kube preview: %d %s", w.Code, w.Body.String())
	}
	if w := send("POST", kubeURL, payload, viewer); w.Code != 403 {
		t.Fatalf("viewer stored evidence: %d", w.Code)
	}
	if w := send("POST", kubeURL, payload, operator); w.Code != 200 {
		t.Fatalf("operator could not store evidence: %d %s", w.Code, w.Body.String())
	}
	if w := send("POST", kubeURL, payload, operator); w.Code != 200 {
		t.Fatalf("could not capture the same observation twice: %d %s", w.Code, w.Body.String())
	}
	if w := send("POST", "/api/clusters/os/diagnostics", `{"vm":"vm-one"}`, operator); w.Code != 200 || !strings.Contains(w.Body.String(), "Compute 서비스") || strings.Contains(w.Body.String(), "unrelated") {
		t.Fatalf("OpenStack diagnostic: %d %s", w.Code, w.Body.String())
	}
	list := store.List()
	if len(list) != 2 || len(list[0].Evidence) != 2 || len(list[1].Evidence) != 2 || list[0].Unit != "" || list[1].Unit != "" {
		t.Fatalf("cluster evidence not linked: %+v", list)
	}
	for _, v := range list {
		if scope, _ := core.IncidentScope(v, false, time.Now()); scope != "review" || v.ClusterProvider == "" {
			t.Fatalf("cluster lifecycle: %+v", v)
		}
		if _, err := remediationFor(v, &runbookService{}); err == nil {
			t.Fatal("attached cluster exposure to remote action")
		}
	}
}
