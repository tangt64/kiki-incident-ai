package main

import (
	"context"
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/securitypatch"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSecurityInspectionHistoryIsReadOnlyAndShowsCurrentKnowledge(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("controller private directory requires Linux; run the Linux test binary")
	}
	root := t.TempDir()
	store, e := core.Open(filepath.Join(root, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	node, e := store.RegisterNode("history-linux", "")
	if e != nil {
		t.Fatal(e)
	}
	var ids []string
	for n, outcome := range []string{"fail", "pass"} {
		scan := core.SecurityScan{ID: fmt.Sprintf("scan-%024x", n+1), NodeID: node.Host, Tool: "openscap", Status: "completed", Profile: "profile", ContentDigest: strings.Repeat("a", 64), PolicyDigest: strings.Repeat("b", 64), ResultDigest: strings.Repeat("c", 64), CompletedAt: time.Now().UTC().Add(time.Duration(n) * time.Millisecond), ExitCode: 0, Findings: []core.SecurityFinding{{ID: "rule", Title: "검사 규칙", Result: outcome}}}
		if e = store.BindSecurityScan(scan.ID, node.Host, node.ID); e != nil {
			t.Fatal(e)
		}
		ids, e = store.CollectSecurityScan(scan)
		if e != nil {
			t.Fatal(e)
		}
	}
	if e = store.VerifySecurityKnowledge(ids[0], "scan-000000000000000000000002", "설정 수정과 같은 정책 재검사 확인", "tester"); e != nil {
		t.Fatal(e)
	}
	calls := 0
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("limit") != "10" {
			t.Error("page not forwarded")
		}
		fmt.Fprint(w, `{"total":2,"offset":0,"limit":10,"jobs":[{"id":"scan-000000000000000000000001","nodeId":"history-linux","profile":"profile","status":"completed","counts":{"fail":1}},{"id":"scan-000000000000000000000002","nodeId":"history-linux","profile":"profile","status":"completed","counts":{"pass":1}}]}`)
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
	handler := apiAccess("admin", tokens, mux)
	get := func(path, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("X-Incident-Token", token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"?limit=0", "?offset=-1", "?limit=51", "?command=unsafe", "?limit=10&limit=20"} {
		if w := get("/api/security-inspection/scans"+path, viewer); w.Code != 400 {
			t.Fatal(path, w.Code)
		}
	}
	if calls != 0 {
		t.Fatal("invalid request reached worker")
	}
	if w := get("/api/security-inspection/scans", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := get("/api/security-inspection/scans?limit=10&offset=0", viewer)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var response struct {
		Jobs []struct {
			Collection struct {
				Collected bool `json:"collected"`
				Current   []struct {
					Status   string `json:"status"`
					Verified bool   `json:"knowledge_verified"`
				} `json:"current_incidents"`
			}
		} `json:"jobs"`
	}
	if e = json.Unmarshal(w.Body.Bytes(), &response); e != nil {
		t.Fatal(e)
	}
	if len(response.Jobs) != 2 || !response.Jobs[0].Collection.Collected || response.Jobs[0].Collection.Current[0].Status != "resolved" || !response.Jobs[0].Collection.Current[0].Verified {
		t.Fatal(w.Body.String())
	}
	v, _ := store.Get(ids[0])
	if len(v.Feedback) != 1 || v.SecurityRule.LastScanID != "scan-000000000000000000000002" {
		t.Fatal("reading history changed knowledge")
	}
}
