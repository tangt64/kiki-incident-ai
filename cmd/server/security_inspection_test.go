package main

import (
	"context"
	"fmt"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/securitypatch"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSecurityInspectionAPIBindsRegisteredNodeAndRejectsPrivilegeBypass(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("controller private directory requires Linux; run the Linux test binary")
	}
	root := t.TempDir()
	store, e := core.Open(filepath.Join(root, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	_, e = store.RegisterNode("test-linux-12", "")
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method == "POST" {
			w.WriteHeader(202)
			fmt.Fprint(w, `{"id":"scan-aaaaaaaaaaaaaaaaaaaaaaaa","nodeId":"test-linux-12","status":"running"}`)
			return
		}
		fmt.Fprint(w, `{"enabled":true,"targets":[{"nodeId":"test-linux-12"}]}`)
	}))
	defer worker.Close()
	ctl, e := securitypatch.New(securitypatch.Config{URL: worker.URL, ReadToken: strings.Repeat("r", 64), ControlToken: strings.Repeat("c", 64), StatePath: filepath.Join(root, "patches.json")}, securitypatch.Callbacks{Actor: func(*http.Request) securitypatch.Actor { return securitypatch.Actor{} }, Resolve: func([]securitypatch.PatchTarget) ([]securitypatch.Target, error) { return nil, nil }, Acquire: func(context.Context, string, string, string) (func(), error) { return func() {}, nil }})
	if e != nil {
		t.Fatal(e)
	}
	defer ctl.Close()
	tokens, e := openTokenRegistry(filepath.Join(root, "tokens.json"))
	if e != nil {
		t.Fatal(e)
	}
	_, viewer, e := tokens.createWithPolicy("viewer", "viewer", nil)
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	registerSecurityInspections(mux, store, ctl)
	handler := apiAccess("test-admin", tokens, mux)
	send := func(method, url, token, body string) int {
		r := httptest.NewRequest(method, url, strings.NewReader(body))
		if token != "" {
			r.Header.Set("X-Incident-Token", token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if code := send("POST", "/api/security-inspection/scans", viewer, `{"nodeId":"test-linux-12"}`); code != 403 {
		t.Fatal(code)
	}
	if code := send("POST", "/api/security-inspection/scans", "test-admin", `{"nodeId":"unregistered"}`); code != 409 {
		t.Fatal(code)
	}
	if code := send("POST", "/api/security-inspection/scans", "test-admin", `{"nodeId":"test-linux-12","command":"unsafe"}`); code != 400 {
		t.Fatal(code)
	}
	if calls != 0 {
		t.Fatal("invalid requests reached worker")
	}
	if code := send("POST", "/api/security-inspection/scans", "test-admin", `{"nodeId":"test-linux-12"}`); code != 202 {
		t.Fatal(code)
	}
	if code := send("POST", "/api/security-inspection/knowledge", viewer, `{}`); code != 403 {
		t.Fatal(code)
	}
	if code := send("POST", "/api/security-inspection/knowledge", "test-admin", `{"actor":"spoofed"}`); code != 400 {
		t.Fatal(code)
	}
}
