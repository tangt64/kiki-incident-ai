package collector

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
)

func TestTargetRegistryAddAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.json")
	r := &TargetRegistry{Path: path}
	if list, err := r.List(); err != nil || len(list) != 0 {
		t.Fatalf("empty registry: %v %v", list, err)
	}
	target, err := r.Add(TargetInput{Name: "실습 서버", Address: "192.168.1.10", Host: "rocky-lab-01", Scheme: "http", Port: 19531})
	if err != nil {
		t.Fatal(err)
	}
	if target.URL != "http://192.168.1.10:19531" || !target.AllowHTTP || target.Host != "rocky-lab-01" {
		t.Fatalf("target: %+v", target)
	}
	list, err := (&TargetRegistry{Path: path}).List()
	if err != nil || len(list) != 1 || list[0] != target {
		t.Fatalf("reloaded targets: %v %v", list, err)
	}
	if _, err := r.Add(TargetInput{Name: "중복", Address: "192.168.1.10", Scheme: "http", Port: 19531}); err == nil {
		t.Fatal("duplicate address accepted")
	}
}

func TestTargetRegistryUpdateHostAddressPreservesTargetID(t *testing.T) {
	r := &TargetRegistry{Path: filepath.Join(t.TempDir(), "targets.json")}
	target, err := r.Add(TargetInput{Name: "lab", Address: "old.example.com", Host: "node01", Scheme: "https", Port: 19531})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.UpdateHostAddress("node01", "new.example.com"); err != nil {
		t.Fatal(err)
	}
	list, err := r.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != target.ID || list[0].URL != "https://new.example.com:19531" {
		t.Fatalf("targets: %+v", list)
	}
	if err := r.UpdateHostAddress("node01", "bad/path"); err == nil {
		t.Fatal("invalid address accepted")
	}
}

func TestTargetRegistryRejectsPublicHTTPAndMalformedAddress(t *testing.T) {
	r := &TargetRegistry{Path: filepath.Join(t.TempDir(), "targets.json")}
	for _, address := range []string{"8.8.8.8", "metadata.example.com", "127.0.0.1@evil"} {
		if _, err := r.Add(TargetInput{Name: "잘못된 주소", Address: address, Scheme: "http", Port: 19531}); err == nil {
			t.Fatalf("accepted %q", address)
		}
	}
	if _, err := r.Add(TargetInput{Name: "외부 HTTPS", Address: "journal.example.com", Scheme: "https", Port: 443}); err != nil {
		t.Fatal(err)
	}
}

func TestRegisteredGatewaydTargetCanFetchJournal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/entries" || r.Header.Get("Range") != "entries=:-1:1" {
			t.Errorf("unexpected gatewayd request: %s %s", r.URL.Path, r.Header.Get("Range"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"MESSAGE\":\"검증용 journal\"}\n"))
	}))
	defer server.Close()
	address, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	r := &TargetRegistry{Path: filepath.Join(t.TempDir(), "targets.json")}
	if _, err := r.Add(TargetInput{Name: "로컬 검증", Address: address, Host: "test-node", Scheme: "http", Port: port}); err != nil {
		t.Fatal(err)
	}
	targets, err := r.List()
	if err != nil || len(targets) != 1 {
		t.Fatalf("registered targets: %v %v", targets, err)
	}
	body, _, err := (Gatewayd{AllowRemoteHTTP: targets[0].AllowHTTP}).Fetch(context.Background(), targets[0].URL, "", 1)
	if err != nil || string(body) != "{\"MESSAGE\":\"검증용 journal\"}\n" {
		t.Fatalf("journal fetch: %q %v", body, err)
	}
}
