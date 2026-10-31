package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
	"kiki-incident-ai/internal/core"
)

type consoleRecord struct {
	ID     string     `json:"id"`
	Host   string     `json:"host"`
	Actor  string     `json:"actor"`
	Owner  string     `json:"owner"`
	At     time.Time  `json:"at"`
	End    *time.Time `json:"ended_at,omitempty"`
	Status string     `json:"status"`
}
type consoleSession struct {
	mu       sync.Mutex
	inputMu  sync.Mutex
	record   consoleRecord
	client   *ssh.Client
	remote   *ssh.Session
	input    io.WriteCloser
	output   chan []byte
	done     chan struct{}
	once     sync.Once
	attached bool
	cancel   context.CancelFunc
}
type consoleManager struct {
	mu          sync.Mutex
	sessions    map[string]*consoleSession
	history     []consoleRecord
	path        string
	store       *core.Store
	credentials *sshCredentialStore
}

func registerSSHConsole(mux *http.ServeMux, store *core.Store, credentials *sshCredentialStore) {
	m := &consoleManager{sessions: map[string]*consoleSession{}, path: credentials.path + ".console-history.json", store: store, credentials: credentials}
	if b, e := os.ReadFile(m.path); e == nil {
		_ = json.Unmarshal(b, &m.history)
	}
	for i := range m.history {
		if m.history[i].Status == "connected" {
			now := time.Now().UTC()
			m.history[i].End = &now
			m.history[i].Status = "server_restarted"
		}
	}
	mux.HandleFunc("/api/ssh/sessions", m.create)
	mux.HandleFunc("/api/ssh/sessions/", m.sessionRoute)
	mux.HandleFunc("/api/ssh/history", func(w http.ResponseWriter, r *http.Request) {
		actor, ok := consoleActor(w, r)
		if !ok {
			return
		}
		if r.Method != "GET" {
			http.Error(w, "method", 405)
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		out := []consoleRecord{}
		for i := len(m.history) - 1; i >= 0; i-- {
			v := m.history[i]
			if actor.Role == "admin" || v.Owner == actor.ID {
				out = append(out, v)
			}
			if len(out) == 100 {
				break
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
}
func consoleActor(w http.ResponseWriter, r *http.Request) (issuedToken, bool) {
	a, ok := r.Context().Value(principalKey{}).(issuedToken)
	if !ok || (a.Role != "admin" && a.Role != "operator") {
		http.Error(w, "SSH 콘솔은 관리자 또는 운영자 로그인이 필요합니다.", 403)
		return a, false
	}
	return a, true
}
func (m *consoleManager) saveLocked() error {
	if len(m.history) > 200 {
		m.history = m.history[len(m.history)-200:]
	}
	b, e := json.Marshal(m.history)
	if e != nil {
		return e
	}
	if e = os.WriteFile(m.path+".tmp", b, 0600); e != nil {
		return e
	}
	return os.Rename(m.path+".tmp", m.path)
}
func (m *consoleManager) finish(s *consoleSession, status string) {
	s.once.Do(func() {
		s.cancel()
		close(s.done)
		s.mu.Lock()
		if s.client != nil {
			_ = s.client.Close()
		}
		s.mu.Unlock()
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.sessions, s.record.ID)
		for i := range m.history {
			if m.history[i].ID == s.record.ID {
				now := time.Now().UTC()
				m.history[i].End = &now
				m.history[i].Status = status
			}
		}
		_ = m.saveLocked()
	})
}
func dialConsole(ctx context.Context, address string, c sshCredential) (*ssh.Client, error) {
	home, e := os.UserHomeDir()
	if e != nil {
		return nil, e
	}
	check, e := knownhosts.New(filepath.Join(home, ".ssh", "known_hosts"))
	if e != nil {
		return nil, errors.New("서버 호스트 키가 등록되지 않았습니다. 노드 SSH 설정에서 호스트 키를 확인하세요")
	}
	methods := []ssh.AuthMethod{}
	if c.IdentityFile != "" {
		keyData, err := os.ReadFile(c.IdentityFile)
		if err != nil {
			return nil, errors.New("저장된 SSH 개인 키를 읽지 못했습니다")
		}
		signer, err := ssh.ParsePrivateKey(keyData)
		if err != nil {
			return nil, errors.New("저장된 SSH 개인 키 형식이 올바르지 않습니다")
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if c.Password != "" && c.IdentityFile == "" {
		methods = append(methods, ssh.Password(c.Password), ssh.KeyboardInteractive(func(user, instruction string, q []string, echo []bool) ([]string, error) {
			a := make([]string, len(q))
			for i := range a {
				a[i] = c.Password
			}
			return a, nil
		}))
	}
	var agentConn net.Conn
	if socket := os.Getenv("SSH_AUTH_SOCK"); socket != "" && c.IdentityFile == "" {
		agentConn, _ = net.DialTimeout("unix", socket, time.Second)
		if agentConn != nil {
			defer agentConn.Close()
			keys, _ := agent.NewClient(agentConn).Signers()
			if len(keys) > 0 {
				methods = append(methods, ssh.PublicKeys(keys...))
			}
		}
	}
	for _, name := range []string{"id_ed25519", "id_rsa", "id_ecdsa"} {
		if c.IdentityFile != "" {
			break
		}
		if b, e := os.ReadFile(filepath.Join(home, ".ssh", name)); e == nil {
			if key, e := ssh.ParsePrivateKey(b); e == nil {
				methods = append(methods, ssh.PublicKeys(key))
			}
		}
	}
	if len(methods) == 0 {
		return nil, errors.New("SSH 비밀번호 또는 서버의 SSH 키를 등록하세요")
	}
	if c.User == "" {
		return nil, errors.New("노드 SSH 계정을 등록하세요")
	}
	target := net.JoinHostPort(address, fmt.Sprint(c.port()))
	conn, e := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", target)
	if e != nil {
		return nil, errors.New("SSH 연결 시간 초과 또는 경로·포트 연결 실패")
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	cc, ch, req, e := ssh.NewClientConn(conn, target, &ssh.ClientConfig{User: c.User, Auth: methods, HostKeyCallback: check, Timeout: 8 * time.Second})
	if e != nil {
		_ = conn.Close()
		if strings.Contains(e.Error(), "knownhosts") {
			return nil, errors.New("SSH 호스트 키가 미등록이거나 변경되었습니다. 노드 접속 설정에서 확인하세요")
		}
		return nil, errors.New("SSH 인증 또는 연결 협상 실패: 등록 계정·비밀번호·키를 확인하세요")
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(cc, ch, req), nil
}
func (m *consoleManager) create(w http.ResponseWriter, r *http.Request) {
	actor, ok := consoleActor(w, r)
	if !ok {
		return
	}
	if r.Method != "POST" {
		http.Error(w, "method", 405)
		return
	}
	var body struct {
		Host string `json:"host"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&body) != nil {
		http.Error(w, "노드를 선택하세요", 400)
		return
	}
	address, c, e := liveDemoTarget(m.store, m.credentials, body.Host)
	if e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	s := &consoleSession{record: consoleRecord{ID: agentID("ssh-"), Host: body.Host, Actor: actor.Label, Owner: actor.ID, At: time.Now().UTC(), Status: "connecting"}, output: make(chan []byte, 32), done: make(chan struct{}), cancel: cancel}
	m.mu.Lock()
	count := 0
	for _, v := range m.sessions {
		if v.record.Owner == actor.ID {
			count++
		}
	}
	if len(m.sessions) >= 8 || count >= 2 {
		m.mu.Unlock()
		cancel()
		http.Error(w, "동시 SSH 접속 한도입니다. 기존 콘솔을 닫으세요.", 429)
		return
	}
	m.sessions[s.record.ID] = s
	m.history = append(m.history, s.record)
	e = m.saveLocked()
	m.mu.Unlock()
	if e != nil {
		m.finish(s, "audit_failed")
		http.Error(w, "접속 기록을 저장할 수 없습니다", 500)
		return
	}
	go func() {
		select {
		case <-ctx.Done():
			m.finish(s, "timeout")
		case <-s.done:
		}
	}()
	client, e := dialConsole(ctx, address, c)
	if e != nil {
		m.finish(s, "failed")
		http.Error(w, e.Error(), 502)
		return
	}
	s.mu.Lock()
	s.client = client
	select {
	case <-s.done:
		_ = client.Close()
		s.mu.Unlock()
		http.Error(w, "SSH 연결 시간 초과", 504)
		return
	default:
	}
	s.mu.Unlock()
	setupTimeout := time.AfterFunc(15*time.Second, func() { _ = client.Close() })
	defer setupTimeout.Stop()
	remote, e := client.NewSession()
	if e == nil {
		e = remote.RequestPty("xterm-256color", 24, 100, ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400})
	}
	var input io.WriteCloser
	var stdout, stderr io.Reader
	if e == nil {
		input, e = remote.StdinPipe()
	}
	if e == nil {
		stdout, e = remote.StdoutPipe()
	}
	if e == nil {
		stderr, e = remote.StderrPipe()
	}
	if e == nil {
		e = remote.Shell()
	}
	if e != nil {
		m.finish(s, "failed")
		http.Error(w, "SSH 터미널을 열 수 없습니다. 계정의 셸·PTY 허용을 확인하세요", 502)
		return
	}
	setupTimeout.Stop()
	s.mu.Lock()
	s.remote = remote
	s.input = input
	s.mu.Unlock()
	m.mu.Lock()
	for i := range m.history {
		if m.history[i].ID == s.record.ID {
			m.history[i].Status = "connected"
		}
	}
	e = m.saveLocked()
	m.mu.Unlock()
	if e != nil {
		m.finish(s, "audit_failed")
		http.Error(w, "접속 기록 저장 실패", 500)
		return
	}
	var readers sync.WaitGroup
	for _, reader := range []io.Reader{stdout, stderr} {
		readers.Add(1)
		go func(reader io.Reader) {
			defer readers.Done()
			b := make([]byte, 8192)
			for {
				n, err := reader.Read(b)
				if n > 0 {
					chunk := append([]byte{}, b[:n]...)
					select {
					case s.output <- chunk:
					case <-s.done:
						return
					}
				}
				if err != nil {
					return
				}
			}
		}(reader)
	}
	go func() { readers.Wait(); close(s.output) }()
	go func() { _ = remote.Wait() }()
	go func() {
		timer := time.NewTimer(20 * time.Second)
		defer timer.Stop()
		select {
		case <-timer.C:
			s.mu.Lock()
			attached := s.attached
			s.mu.Unlock()
			if !attached {
				m.finish(s, "unattached")
			}
		case <-s.done:
		}
	}()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.record)
}
func (m *consoleManager) sessionRoute(w http.ResponseWriter, r *http.Request) {
	actor, ok := consoleActor(w, r)
	if !ok {
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/ssh/sessions/"), "/")
	m.mu.Lock()
	s := m.sessions[parts[0]]
	m.mu.Unlock()
	if s == nil {
		if len(parts) == 1 && r.Method == "DELETE" {
			_ = json.NewEncoder(w).Encode(map[string]bool{"closed": true})
			return
		}
		http.Error(w, "SSH 연결이 종료되었습니다. 다시 연결하세요", 404)
		return
	}
	if s.record.Owner != actor.ID {
		http.Error(w, "본인의 SSH 콘솔만 사용할 수 있습니다", 403)
		return
	}
	if len(parts) == 1 && r.Method == "DELETE" {
		m.finish(s, "disconnected")
		_ = json.NewEncoder(w).Encode(map[string]bool{"closed": true})
		return
	}
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	switch parts[1] {
	case "output":
		if r.Method != "GET" {
			http.Error(w, "method", 405)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "stream unavailable", 500)
			return
		}
		s.mu.Lock()
		if s.attached {
			s.mu.Unlock()
			http.Error(w, "이미 연결된 콘솔입니다", 409)
			return
		}
		s.attached = true
		s.mu.Unlock()
		defer m.finish(s, "disconnected")
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(200)
		flusher.Flush()
		enc := json.NewEncoder(w)
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			var chunk []byte
			var open bool
			select {
			case chunk, open = <-s.output:
				if !open {
					return
				}
			case <-ticker.C:
			case <-r.Context().Done():
				return
			case <-s.done:
				return
			}
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Second))
			if enc.Encode(map[string][]byte{"data": chunk}) != nil {
				return
			}
			flusher.Flush()
		}
	case "input":
		if r.Method != "POST" {
			http.Error(w, "method", 405)
			return
		}
		var body struct {
			Data string `json:"data"`
			Cols int    `json:"cols"`
			Rows int    `json:"rows"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&body) != nil || len(body.Data) > 8192 {
			http.Error(w, "입력 크기가 너무 큽니다", 400)
			return
		}
		s.inputMu.Lock()
		defer s.inputMu.Unlock()
		if s.input == nil {
			http.Error(w, "연결 준비 중", 409)
			return
		}
		if body.Cols != 0 || body.Rows != 0 {
			if body.Cols < 2 || body.Cols > 500 || body.Rows < 2 || body.Rows > 200 {
				http.Error(w, "terminal size", 400)
				return
			}
			if s.remote.WindowChange(body.Rows, body.Cols) != nil {
				http.Error(w, "크기 변경 실패", 502)
				return
			}
		}
		if body.Data != "" {
			if _, e := io.WriteString(s.input, body.Data); e != nil {
				http.Error(w, "SSH 입력 실패", 502)
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	default:
		http.NotFound(w, r)
	}
}
