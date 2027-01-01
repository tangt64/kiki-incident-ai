package main

import (
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExperienceIsolation(t *testing.T) {
	path := t.TempDir() + "/x"
	s, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.RegisterNode("private.example", "10.2.3.4")
	s.SaveInspection(core.NodeInspection{Host: "private.example", At: time.Now(), Status: "critical", Analysis: "CANARY", Metrics: map[string]float64{"cpu_percent": 52, "CANARY": 23}})
	s.AddAgentMessage(core.AgentMessage{Host: "private.example", Role: "observer", Text: "CANARY"})
	e := newPublicExperience(path+".demo", s, nil, nil)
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
	preview := req("GET", "settings/experience?preview=live", "admin-test", "", 200)
	if !strings.Contains(preview, "52") || strings.Contains(preview, "CANARY") || strings.Contains(preview, "private.example") {
		t.Fatal("unsafe preview")
	}
	req("POST", "experience/start?mode=live", "", "", 403)
	req("PUT", "settings/experience", "admin-test", `{"live":true,"simulation":true}`, 200)
	if !newPublicExperience(path+".demo", s, nil, nil).policy.Live {
		t.Fatal("not persisted")
	}
	live, sim := start("live"), start("simulation")
	body := req("GET", "experience/view", live, "", 200)
	for _, k := range []string{"CANARY", "private.example", "10.2.3.4"} {
		if strings.Contains(body, k) {
			t.Fatal("disclosure")
		}
	}
	if !strings.Contains(body, "52") {
		t.Fatal(body)
	}
	if strings.Contains(req("GET", "experience/view", sim, "", 200), "nodes") {
		t.Fatal("simulation fetched live data")
	}
	for _, p := range []string{"users", "settings/ssh", "settings/experience", "ask", "incidents", "session", "agent/status", "experience/other"} {
		for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
			req(m, p, live, "", 403)
		}
	}
	req("GET", "experience/view", live, "", 429)
	req("PUT", "settings/experience", "admin-test", `{"simulation":true}`, 200)
	req("GET", "experience/view", live, "", 401)
	v := e.sessions[sessionHash(sim)]
	v.expiry = time.Now()
	e.sessions[sessionHash(sim)] = v
	req("GET", "experience/view", sim, "", 401)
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
