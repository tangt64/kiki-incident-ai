package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"kiki-incident-ai/internal/core"
)

func consoleRequest(method, path, body string, actor issuedToken) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, actor))
}
func TestConsoleAccessAndOwnership(t *testing.T) {
	store, e := core.Open(filepath.Join(t.TempDir(), "store.json"))
	if e != nil {
		t.Fatal(e)
	}
	creds := &sshCredentialStore{path: filepath.Join(t.TempDir(), "credentials"), items: map[string]sshCredential{}}
	mux := http.NewServeMux()
	registerSSHConsole(mux, store, creds)
	for _, method := range []string{"GET", "POST"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, consoleRequest(method, "/api/ssh/sessions", `{"host":"node-1"}`, issuedToken{ID: "viewer", Role: "viewer"}))
		if w.Code != 403 {
			t.Fatalf("viewer allowed: %d", w.Code)
		}
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, consoleRequest("POST", "/api/ssh/sessions", `{"host":"demo-1"}`, issuedToken{ID: "a", Role: "admin"}))
	if w.Code != 400 {
		t.Fatalf("unregistered node allowed: %d", w.Code)
	}
	_, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &consoleSession{record: consoleRecord{ID: "one", Owner: "a"}, cancel: cancel, done: make(chan struct{})}
	m := &consoleManager{sessions: map[string]*consoleSession{"one": s}}
	for _, path := range []string{"/api/ssh/sessions/one/output", "/api/ssh/sessions/one/input", "/api/ssh/sessions/one"} {
		w := httptest.NewRecorder()
		m.sessionRoute(w, consoleRequest("GET", path, "", issuedToken{ID: "b", Role: "admin"}))
		if w.Code != 403 {
			t.Fatalf("another owner's console allowed: %d", w.Code)
		}
	}
}

func TestConsoleSSHPTYAndHostKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	// os.UserHomeDir uses USERPROFILE on Windows. Never read the real user's
	// trust store or private keys in this test.
	t.Setenv("USERPROFILE", home)
	t.Setenv("SSH_AUTH_SOCK", "")
	_ = os.Mkdir(filepath.Join(home, ".ssh"), 0700)
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewSignerFromKey(private)
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if c.User() != "lab" || string(password) != "test-password" {
			return nil, io.EOF
		}
		return nil, nil
	}}
	cfg.AddHostKey(key)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	p, _ := strconv.Atoi(port)
	line := knownhosts.Line([]string{knownhosts.Normalize(listener.Addr().String())}, key.PublicKey())
	_ = os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte(line+"\n"), 0600)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		raw, e := listener.Accept()
		if e != nil {
			return
		}
		defer raw.Close()
		_, channels, requests, e := ssh.NewServerConn(raw, cfg)
		if e != nil {
			return
		}
		go ssh.DiscardRequests(requests)
		for newChannel := range channels {
			ch, req, e := newChannel.Accept()
			if e != nil {
				return
			}
			go func() {
				defer ch.Close()
				for r := range req {
					if r.Type == "shell" {
						_ = r.Reply(true, nil)
						_, _ = io.Copy(ch, ch)
						return
					}
					_ = r.Reply(r.Type == "pty-req" || r.Type == "window-change", nil)
				}
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, e := dialConsole(ctx, "127.0.0.1", sshCredential{User: "lab", Password: "test-password", Port: p})
	if e != nil {
		t.Fatal(e)
	}
	session, e := client.NewSession()
	if e != nil {
		t.Fatal(e)
	}
	if e = session.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); e != nil {
		t.Fatal(e)
	}
	input, _ := session.StdinPipe()
	output, _ := session.StdoutPipe()
	if e = session.Shell(); e != nil {
		t.Fatal(e)
	}
	if e = session.WindowChange(32, 100); e != nil {
		t.Fatal(e)
	}
	_, _ = input.Write([]byte("hello\x03"))
	buf := make([]byte, 6)
	if _, e = io.ReadFull(output, buf); e != nil || !bytes.Equal(buf, []byte("hello\x03")) {
		t.Fatalf("interactive bytes lost: %q %v", buf, e)
	}
	_ = client.Close()
	select {
	case <-serverDone:
	case <-ctx.Done():
		t.Fatal("SSH connection did not close")
	}
	// An absent trust file must fail before contacting an untrusted server.
	_ = os.Remove(filepath.Join(home, ".ssh", "known_hosts"))
	if _, e = dialConsole(ctx, "127.0.0.1", sshCredential{User: "lab", Password: "test-password", Port: p}); e == nil {
		t.Fatal("missing host key accepted")
	}
}

func TestConsoleRejectsChangedHostKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SSH_AUTH_SOCK", "")
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	keys := make([]ssh.Signer, 2)
	for i := range keys {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i], err = ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	line := knownhosts.Line([]string{knownhosts.Normalize(listener.Addr().String())}, keys[0].PublicKey())
	if err := os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(keys[1])
		conn, _, _, _ := ssh.NewServerConn(raw, cfg)
		if conn != nil {
			_ = conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	p, _ := strconv.Atoi(port)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := dialConsole(ctx, "127.0.0.1", sshCredential{User: "lab", Password: "test-only", Port: p})
	if client != nil {
		_ = client.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "SSH 호스트 키") {
		t.Fatalf("changed host key was not rejected: %v", err)
	}
	_ = listener.Close()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("SSH test server did not close")
	}
}

func TestConsoleOutputStreamingAndAudit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &consoleSession{record: consoleRecord{ID: "one", Owner: "a", Status: "connected"}, cancel: cancel, done: make(chan struct{}), output: make(chan []byte, 2)}
	s.output <- []byte("한글\x1b[32m")
	close(s.output)
	m := &consoleManager{sessions: map[string]*consoleSession{"one": s}, history: []consoleRecord{s.record}, path: filepath.Join(t.TempDir(), "history.json")}
	server := httptest.NewServer(compressAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.sessionRoute(w, r.WithContext(context.WithValue(ctx, principalKey{}, issuedToken{ID: "a", Role: "operator"})))
	})))
	defer server.Close()
	req, _ := http.NewRequest("GET", server.URL+"/api/ssh/sessions/one/output", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	res, e := http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	if res.Header.Get("Content-Encoding") != "" {
		t.Fatal("stream was compressed and buffered")
	}
	var chunk struct {
		Data []byte `json:"data"`
	}
	if e = json.NewDecoder(res.Body).Decode(&chunk); e != nil {
		t.Fatal(e)
	}
	if string(chunk.Data) != "한글\x1b[32m" {
		t.Fatal("terminal data corrupted")
	}
	_, _ = io.Copy(io.Discard, res.Body)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sessions) != 0 || m.history[0].End == nil {
		t.Fatal("disconnected session not cleaned up")
	}
	b, e := os.ReadFile(m.path)
	if e != nil || !strings.Contains(string(b), "disconnected") {
		t.Fatal("audit not saved")
	}
}
