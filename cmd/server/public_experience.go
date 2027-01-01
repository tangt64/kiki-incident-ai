package main

import (
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type experiencePolicy struct {
	Live       bool `json:"live"`
	Simulation bool `json:"simulation"`
}

func (p experiencePolicy) allows(mode string) bool {
	return mode == "live" && p.Live || mode == "simulation" && p.Simulation
}

type experienceSession struct {
	mode         string
	account      string
	expiry, next time.Time
}
type experienceQuota struct {
	until time.Time
	count int
}
type publicExperience struct {
	mu       sync.Mutex
	path     string
	policy   experiencePolicy
	sessions map[string]experienceSession
	limits   map[string]experienceQuota
	store    *core.Store
	llm      *llmSettings
	security *daybreakService
}

func newPublicExperience(path string, s *core.Store, l *llmSettings, d *daybreakService) *publicExperience {
	e := &publicExperience{path: path, store: s, llm: l, security: d, sessions: map[string]experienceSession{}, limits: map[string]experienceQuota{}}
	var p experiencePolicy
	if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &p) == nil {
		e.policy = p
	}
	return e
}
func (e *publicExperience) save(p experiencePolicy) error {
	f, err := os.CreateTemp(filepath.Dir(e.path), ".experience-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(p)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), e.path)
}
func (e *publicExperience) settings(w http.ResponseWriter, r *http.Request) {
	if museumActor(r).Role != "admin" {
		w.WriteHeader(403)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var p experiencePolicy
	switch r.Method {
	case "GET":
		if r.URL.Query().Get("preview") == "live" {
			view := map[string]any{"mode": "live", "role": "demo"}
			e.live(view)
			respond(w, 200, view)
			return
		}
		e.mu.Lock()
		p = e.policy
		e.mu.Unlock()
	case "PUT":
		if !decode(w, r, &p) {
			return
		}
		e.mu.Lock()
		if err := e.save(p); err != nil {
			e.mu.Unlock()
			http.Error(w, "설정 저장 실패", 500)
			return
		}
		e.policy = p
		for key, v := range e.sessions {
			if !p.allows(v.mode) {
				delete(e.sessions, key)
			}
		}
		e.mu.Unlock()
	default:
		w.WriteHeader(405)
		return
	}
	respond(w, 200, p)
}
func (e *publicExperience) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/experience/") {
			if r.Header.Get("X-Kiki-Demo") != "" {
				w.WriteHeader(403)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !sameOrigin(r) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			w.WriteHeader(403)
			return
		}
		e.handle(w, r)
	})
}
func (e *publicExperience) handle(w http.ResponseWriter, r *http.Request) {
	status, body := e.authorizeExperience(r)
	if status == 429 && r.Method == "POST" {
		w.Header().Set("Retry-After", "60")
	}
	if body == nil {
		w.WriteHeader(status)
		return
	}
	if result, ok := body.(map[string]any); ok && r.URL.Path == "/api/experience/view" && result["mode"] == "live" {
		e.live(result)
	}
	respond(w, status, body)
}

func (e *publicExperience) authorizeExperience(r *http.Request) (int, any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	key := sessionHash(r.Header.Get("X-Kiki-Demo"))
	switch r.Method + " " + r.URL.Path {
	case "GET /api/experience/options":
		return 200, e.policy
	case "POST /api/experience/start":
		mode := r.URL.Query().Get("mode")
		if !e.policy.allows(mode) || r.Header.Get("X-Kiki-Start") != "1" {
			return 403, nil
		}
		for k, v := range e.sessions {
			if !v.expiry.After(now) {
				delete(e.sessions, k)
			}
		}
		for k, v := range e.limits {
			if !v.until.After(now) {
				delete(e.limits, k)
			}
		}
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			if src := net.ParseIP(r.Header.Get("X-Real-IP")); src != nil {
				host = src.String()
			}
		}
		q := e.limits[host]
		if len(e.sessions) >= 50 || len(e.limits) >= 1024 || q.count >= 6 {
			return 429, nil
		}
		if q.count == 0 {
			q.until = now.Add(time.Minute)
		}
		q.count++
		e.limits[host] = q
		secret := secretString()
		session := experienceSession{mode: mode, expiry: now.Add(30 * time.Minute)}
		reply := map[string]any{"token": secret, "ttl": 1800, "role": "demo", "mode": mode}
		if r.URL.Query().Get("account") == "temporary" && mode == "simulation" {
			session.account = "demo-" + sessionHash(secretString())[:12]
			reply["account"] = session.account
		}
		e.sessions[sessionHash(secret)] = session
		return 200, reply
	case "DELETE /api/experience/session":
		delete(e.sessions, key)
		return 204, nil
	case "GET /api/experience/view":
		v, ok := e.sessions[key]
		if !ok || !v.expiry.After(now) || !e.policy.allows(v.mode) {
			delete(e.sessions, key)
			return 401, nil
		}
		if now.Before(v.next) {
			return 429, nil
		}
		v.next = now.Add(2 * time.Second)
		e.sessions[key] = v
		result := map[string]any{"mode": v.mode, "role": "demo", "ttl": int(v.expiry.Sub(now).Seconds())}
		if v.account != "" {
			result["account"] = v.account
		}
		return 200, result
	default:
		return 403, nil
	}
}

type demoNode struct {
	State             string
	CPU, Memory, Disk *int
}

func percent(m map[string]float64, k string) *int {
	n, ok := m[k]
	if !ok || math.IsNaN(n) || n < 0 || n > 100 {
		return nil
	}
	v := int(math.Round(n))
	return &v
}
func (e *publicExperience) live(out map[string]any) {
	nodes := []demoNode{}
	for _, v := range e.store.WatchSummaries() {
		state := "unknown"
		switch v.Status {
		case "ok", "normal", "healthy":
			state = "ok"
		case "warning", "critical":
			state = v.Status
		}
		nodes = append(nodes, demoNode{state, percent(v.Metrics, "cpu_percent"), percent(v.Metrics, "memory_percent"), percent(v.Metrics, "disk_percent")})
	}
	out["nodes"] = nodes
	out["activity"] = e.store.DemoActivity()
	if e.llm != nil {
		e.llm.mu.RLock()
		if g := e.llm.health.GPU; g != nil && time.Since(g.At) < time.Minute && g.Percent >= 0 && g.Percent <= 100 {
			out["gpu"] = g.Percent
		}
		e.llm.mu.RUnlock()
	}
	if d := e.security; d != nil && d.mu.TryLock() {
		checked, findings := 0, 0
		for _, v := range d.disk.Results {
			if v.Error == "" {
				checked++
				findings += len(v.Findings)
			}
		}
		d.mu.Unlock()
		out["security"] = map[string]int{"checked": checked, "findings": findings}
	}
}
