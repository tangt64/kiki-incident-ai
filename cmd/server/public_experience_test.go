package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExperienceIsolation(t *testing.T) {
	path := t.TempDir() + "/x"
	e := newPublicExperience(path + ".demo")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/settings/experience", e.settings)
	h := e.wrap(apiAccess("admin-test", nil, mux))
	req := func(method, p, k, b string, want int) string {
		r := httptest.NewRequest(method, "/api/"+p, strings.NewReader(b))
		r.Header.Set("X-Kiki-Start", "1")
		if k == "admin-test" {
			r.Header.Set("X-Incident-Token", k)
		} else if k != "" {
			r.Header.Set("X-Kiki-Demo", k)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if want != w.Code {
			t.Fatalf("%s %d want %d", p, w.Code, want)
		}
		return w.Body.String()
	}
	start := func(mode string) string {
		var v struct{ Token string }
		json.Unmarshal([]byte(req("POST", "experience/start?mode="+mode, "", "", 200)), &v)
		return v.Token
	}
	req("POST", "experience/start?mode=live", "", "", 403)
	req("PUT", "settings/experience", "admin-test", `{"simulation":true}`, 200)
	if !newPublicExperience(path + ".demo").policy.Simulation {
		t.Fatal("not persisted")
	}
	req("POST", "experience/start?mode=live", "", "", 403)
	guest, sim := start("simulation"), start("simulation")
	body := req("GET", "experience/view", guest, "", 200)
	var fields map[string]any
	if json.Unmarshal([]byte(body), &fields) != nil || len(fields) != 4 || fields["account"] == nil || fields["mode"] != "simulation" || fields["ttl"] == nil || fields["role"] != "demo" {
		t.Fatal("unexpected public data")
	}
	for _, p := range []string{"users", "settings/ssh", "settings/experience", "ask", "incidents", "session", "agent/status", "experience/other"} {
		for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
			req(m, p, guest, "", 403)
		}
	}
	req("GET", "experience/view", guest, "", 429)
	v := e.sessions[sessionHash(sim)]
	v.expiry = time.Now()
	e.sessions[sessionHash(sim)] = v
	req("GET", "experience/view", sim, "", 401)
	req("PUT", "settings/experience", "admin-test", `{"simulation":false}`, 200)
	req("GET", "experience/view", guest, "", 401)
	req("PUT", "settings/experience", "admin-test", `{"simulation":true}`, 200)
	accounts := map[string]bool{}
	for i := 0; i < 2; i++ {
		var temp struct{ Token, Account, Role string }
		raw := req("POST", "experience/start?mode=simulation&account=temporary", "", "", 200)
		if json.Unmarshal([]byte(raw), &temp) != nil || temp.Role != "demo" || !strings.HasPrefix(temp.Account, "demo-") || accounts[temp.Account] {
			t.Fatal("invalid temporary account")
		}
		accounts[temp.Account] = true
		view := req("GET", "experience/view", temp.Token, "", 200)
		if !strings.Contains(view, temp.Account) || strings.Contains(view, "nodes") {
			t.Fatal("account isolation failed")
		}
		req("POST", "incidents", temp.Token, "", 403)
		req("GET", "users", temp.Token, "", 403)
		req("DELETE", "experience/session", temp.Token, "", 204)
		req("GET", "experience/view", temp.Token, "", 401)
	}
	for i := 0; i < 2; i++ {
		start("simulation")
	}
	req("POST", "experience/start?mode=simulation", "", "", 429)
}
