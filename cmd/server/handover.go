package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

// This mode never opens the incident store or starts scheduled jobs.
// The launcher supplies the root token and public-to-all-roles views by pipe.
type handoverView struct {
	Token string
	At    time.Time
	Views map[string]json.RawMessage
}

func (v handoverView) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Kiki-API", "handover")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	switch r.URL.Path {
	case "/health":
		w.Header().Set("Retry-After", "2")
		respond(w, 202, map[string]any{"status": "updating", "ready": false, "version": buildVersion})
		return
	case "/api/session", "/api/auth/status", "/api/agent/status", "/api/agent/messages", "/api/watch/nodes":
	default:
		w.WriteHeader(404)
		return
	}
	// Reload atomic registry files to respect expiry, logout and revocation.
	tokens, err := openTokenRegistry("tokens.json")
	users := &userRegistry{}
	data, readErr := os.ReadFile("incidents.json.users.json")
	if err != nil || (readErr != nil && !os.IsNotExist(readErr)) || (readErr == nil && json.Unmarshal(data, &users.data) != nil) {
		w.WriteHeader(503)
		return
	}
	apiAccess(v.Token, tokens, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := v.Views[r.URL.Path]
		if !ok || time.Since(v.At) > 120*time.Second {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(503)
			return
		}
		w.Header().Set("X-Kiki-Snapshot-At", v.At.UTC().Format(time.RFC3339))
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}), users).ServeHTTP(w, r)
}

func serveHandover() error {
	var v handoverView
	if err := json.NewDecoder(os.Stdin).Decode(&v); err != nil || v.Token == "" || v.At.IsZero() {
		return fmt.Errorf("invalid handover input")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	fmt.Println(l.Addr().(*net.TCPAddr).Port)
	s := http.Server{Handler: v, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second}
	time.AfterFunc(5*time.Minute, func() { s.Close() })
	return s.Serve(l)
}
