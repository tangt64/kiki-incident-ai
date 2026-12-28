package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenStackApplicationCredentialAndPagination(t *testing.T) {
	var server *httptest.Server
	pages := 0
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/auth/tokens":
			var request map[string]any
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				return
			}
			auth := request["auth"].(map[string]any)
			if _, scoped := auth["scope"]; scoped {
				t.Error("application credential must not send a project scope")
			}
			identity := auth["identity"].(map[string]any)
			credential := identity["application_credential"].(map[string]any)
			if credential["id"] != "app-id" || credential["secret"] != "app-secret" {
				t.Errorf("unexpected auth payload: %#v", identity)
			}
			w.Header().Set("X-Subject-Token", "scoped-token")
			json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{"catalog": []any{map[string]any{"type": "compute", "endpoints": []any{map[string]any{"interface": "public", "region": "RegionOne", "url": server.URL + "/v2.1"}}}}}})
		case "/v2.1/servers/detail":
			pages++
			if r.Header.Get("X-Auth-Token") != "scoped-token" {
				t.Error("missing X-Auth-Token")
			}
			if r.URL.Query().Get("marker") == "" {
				json.NewEncoder(w).Encode(map[string]any{"servers": []any{map[string]string{"id": "vm-1", "name": "first", "status": "ACTIVE"}}, "servers_links": []any{map[string]string{"rel": "next", "href": server.URL + "/v2.1/servers/detail?marker=vm-1"}}})
			} else if r.URL.Query().Get("marker") == "vm-1" {
				json.NewEncoder(w).Encode(map[string]any{"servers": []any{map[string]string{"id": "vm-2", "name": "second", "status": "SHUTOFF"}}})
			} else {
				t.Errorf("unexpected marker: %q", r.URL.RawQuery)
			}
		case "/v2.1/os-hypervisors":
			json.NewEncoder(w).Encode(map[string]any{"hypervisors": []any{map[string]any{"id": "host-1", "hypervisor_hostname": "compute-1", "host_ip": "10.0.0.10", "state": "up", "status": "enabled"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	c := cloudCluster{Provider: "openstack", Endpoint: server.URL + "/v3", Interface: "public", AuthMethod: "application_credential", AppCredentialID: "app-id", AppCredentialSecret: "app-secret"}
	registry, err := openClusters(filepath.Join(t.TempDir(), "clusters.json"))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registry.register(mux)
	request := httptest.NewRequest("POST", "/api/clusters", strings.NewReader(`{"provider":"openstack","name":"demo","endpoint":"`+server.URL+`/v3","auth_method":"application_credential","app_credential_id":"app-id","app_credential_secret":"app-secret"}`))
	out := httptest.NewRecorder()
	mux.ServeHTTP(out, request)
	if out.Code != 201 || strings.Contains(out.Body.String(), "app-secret") || strings.Contains(out.Body.String(), "app-id") {
		t.Fatalf("app credential registration: %d %s", out.Code, out.Body.String())
	}
	nodes, err := c.discover(context.Background())
	if err != nil || pages != 2 || len(nodes) != 3 || nodes[1].Name != "second" || nodes[1].Status != "shutoff" || nodes[2].Kind != "hypervisor" || nodes[2].Status != "up" {
		t.Fatalf("nodes=%+v pages=%d err=%v", nodes, pages, err)
	}
	if strings.Contains(string(clusterTestJSON(t, c.public())), "app-secret") || strings.Contains(string(clusterTestJSON(t, c.public())), "app-id") {
		t.Fatal("application secret leaked")
	}
}

func clusterTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestOpenStackClusterDiscoveryAndSecretMasking(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/auth/tokens":
			if r.Method != "POST" {
				t.Errorf("auth method = %s", r.Method)
			}
			w.Header().Set("X-Subject-Token", "scoped-token")
			json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{"catalog": []any{map[string]any{"type": "compute", "endpoints": []any{map[string]any{"interface": "public", "region": "RegionOne", "url": server.URL + "/v2.1"}}}}}})
		case "/v2.1/servers/detail":
			if r.Header.Get("X-Auth-Token") != "scoped-token" {
				t.Errorf("missing scoped token")
			}
			json.NewEncoder(w).Encode(map[string]any{"servers": []any{map[string]any{"id": "vm-1", "name": "lab-vm", "status": "ACTIVE", "addresses": map[string]any{"net": []any{map[string]string{"addr": "10.0.0.3", "OS-EXT-IPS:type": "fixed"}}}}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	r, err := openClusters(filepath.Join(t.TempDir(), "clusters.json"))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	r.register(mux)
	input := `{"name":"lab","provider":"openstack","endpoint":"` + server.URL + `/v3","username":"user","password":"private-password","project":"demo","region":"RegionOne"}`
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/clusters", strings.NewReader(input)))
	if w.Code != 201 || strings.Contains(w.Body.String(), "private-password") {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var created cloudCluster
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/clusters/"+created.ID+"/sync", strings.NewReader("{}")))
	if w.Code != 200 {
		t.Fatalf("sync: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/clusters", nil))
	if w.Code != 200 || strings.Contains(w.Body.String(), "private-password") || !strings.Contains(w.Body.String(), "lab-vm") {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
}

func TestKubernetesClusterDiscovery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/nodes" || r.Header.Get("Authorization") != "Bearer read-token" {
			http.Error(w, "unauthorized", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"items":[{"metadata":{"name":"worker-1","uid":"uid-1"},"status":{"addresses":[{"type":"InternalIP","address":"10.1.2.3"}],"conditions":[{"type":"Ready","status":"True"}]}},{"metadata":{"name":"worker-2","uid":"uid-2"},"status":{"conditions":[{"type":"Ready","status":"False"}]}}]}`))
	}))
	defer server.Close()
	nodes, err := (cloudCluster{Provider: "kubernetes", Endpoint: server.URL, Token: "read-token"}).discover(context.Background())
	if err != nil || len(nodes) != 2 || nodes[0].Status != "ready" || nodes[0].Address != "10.1.2.3" || nodes[1].Status != "not_ready" {
		t.Fatalf("nodes=%+v err=%v", nodes, err)
	}
}

func TestClusterManagementRequiresAdmin(t *testing.T) {
	r, err := openClusters(filepath.Join(t.TempDir(), "clusters.json"))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	r.register(mux)
	tokens, err := openTokenRegistry(filepath.Join(t.TempDir(), "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"viewer", "operator"} {
		_, value, err := tokens.createWithPolicy(role, role, nil)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest("POST", "/api/clusters", strings.NewReader(`{}`))
		request.Header.Set("X-Incident-Token", value)
		out := httptest.NewRecorder()
		apiAccess("root-only", tokens, mux).ServeHTTP(out, request)
		if out.Code != 403 {
			t.Fatalf("%s role: status %d", role, out.Code)
		}
	}
}
