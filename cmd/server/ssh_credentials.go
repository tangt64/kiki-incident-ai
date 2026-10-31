package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/core"
)

var sshUserPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`)

type sshCredential struct {
	User           string `json:"user"`
	Password       string `json:"password,omitempty"`
	SudoPassword   string `json:"sudo_password,omitempty"`
	Port           int    `json:"port,omitempty"`
	IdentityFile   string `json:"-"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
}

func (c sshCredential) port() int {
	if c.Port == 0 {
		return 22
	}
	return c.Port
}

type sshCredentialStore struct {
	mu              sync.RWMutex
	path            string
	items           map[string]sshCredential
	profilePath     string
	profiles        map[string]sshCredential
	assignments     map[string]string
	keyPath         string
	privateKeys     map[string]string
	keyFiles        map[string]string
	keyFingerprints map[string]string
}

func openSSHCredentials(path string) (*sshCredentialStore, error) {
	s := &sshCredentialStore{path: path, items: map[string]sshCredential{}, profilePath: path + ".profiles.json", profiles: map[string]sshCredential{}, assignments: map[string]string{}, keyPath: path + ".keys.enc", privateKeys: map[string]string{}, keyFiles: map[string]string{}, keyFingerprints: map[string]string{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := s.loadProfiles(); err != nil {
			return nil, err
		}
		return s, s.loadPrivateKeys()
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.items); err != nil {
		return nil, err
	}
	if s.items == nil {
		s.items = map[string]sshCredential{}
	}
	if err := s.loadProfiles(); err != nil {
		return nil, err
	}
	return s, s.loadPrivateKeys()
}

func (s *sshCredentialStore) get(host string) sshCredential {
	s.mu.RLock()
	defer s.mu.RUnlock()
	value := s.items[host]
	if name := s.assignments[host]; name != "" {
		value = s.profiles[name]
	}
	value.IdentityFile = s.keyFiles[host]
	value.KeyFingerprint = s.keyFingerprints[host]
	return value
}

func (s *sshCredentialStore) save(host string, value sshCredential) error {
	if !sshUserPattern.MatchString(value.User) || len(value.Password) > 1024 || len(value.SudoPassword) > 1024 || strings.ContainsAny(value.SudoPassword, "\r\n") || value.Port < 0 || value.Port > 65535 {
		return errors.New("SSH 계정·포트 형식을 확인하세요")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	value.IdentityFile, value.KeyFingerprint = "", ""
	if value.Password == "" {
		if s.assignments[host] == "" {
			value.Password = s.items[host].Password
		}
	}
	if value.SudoPassword == "" && s.assignments[host] == "" {
		value.SudoPassword = s.items[host].SudoPassword
	}
	if value.Port == 0 {
		value.Port = s.items[host].port()
		if name := s.assignments[host]; name != "" {
			value.Port = s.profiles[name].port()
		}
	}
	s.items[host] = value
	delete(s.assignments, host)
	if err := s.persist(); err != nil {
		return err
	}
	return s.persistProfiles()
}

func (s *sshCredentialStore) remove(host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, host)
	delete(s.assignments, host)
	if err := s.persist(); err != nil {
		return err
	}
	if err := s.removePrivateKeyLocked(host); err != nil {
		return err
	}
	return s.persistProfiles()
}

func (s *sshCredentialStore) persist() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(s.items)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".ssh-credentials-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := protectSSHCredentialFile(f); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), s.path)
}

func (s *sshCredentialStore) register(mux *http.ServeMux, root string, nodes *core.Store) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) == 1 {
			return true
		}
		http.Error(w, "administrator token required", 403)
		return false
	}
	registered := func(host string) bool {
		for _, node := range nodes.Nodes() {
			if node.Registered && node.Host == host && node.Address != "" {
				return true
			}
		}
		return false
	}
	addressFor := func(host string) string {
		for _, node := range nodes.Nodes() {
			if node.Registered && node.Host == host && executionAddressPattern.MatchString(node.Address) {
				return node.Address
			}
		}
		return ""
	}
	mux.HandleFunc("GET /api/settings/ssh", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		result := map[string]any{}
		for _, node := range nodes.Nodes() {
			if !node.Registered || node.Address == "" {
				continue
			}
			cred := s.get(node.Host)
			result[node.Host] = map[string]any{"address": node.Address, "user": cred.User, "port": cred.port(), "has_password": cred.Password != "", "has_sudo_password": cred.SudoPassword != "", "has_private_key": cred.IdentityFile != "", "key_fingerprint": cred.KeyFingerprint, "profile": s.profileFor(node.Host)}
		}
		respond(w, 200, result)
	})
	mux.HandleFunc("PUT /api/settings/ssh/{host}", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		host := r.PathValue("host")
		if !registered(host) {
			http.Error(w, "등록된 IP 주소가 있는 노드를 선택하세요", 400)
			return
		}
		var input sshCredential
		if !decode(w, r, &input) {
			return
		}
		if err := s.save(host, input); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		respond(w, 200, map[string]any{"host": host, "user": input.User, "port": s.get(host).port(), "has_password": s.get(host).Password != "", "has_sudo_password": s.get(host).SudoPassword != ""})
	})
	mux.HandleFunc("DELETE /api/settings/ssh/{host}", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		if err := s.remove(r.PathValue("host")); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		respond(w, 200, map[string]bool{"deleted": true})
	})
	mux.HandleFunc("PUT /api/settings/ssh/{host}/private-key", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		host := r.PathValue("host")
		if !registered(host) {
			http.Error(w, "등록된 IP 주소가 있는 노드를 선택하세요", 400)
			return
		}
		var input struct {
			PrivateKey string `json:"private_key"`
		}
		if !decode(w, r, &input) {
			return
		}
		fingerprint, err := s.savePrivateKey(host, input.PrivateKey)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		respond(w, 200, map[string]any{"host": host, "has_private_key": true, "key_fingerprint": fingerprint})
	})
	mux.HandleFunc("DELETE /api/settings/ssh/{host}/private-key", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		if err := s.removePrivateKey(r.PathValue("host")); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		respond(w, 200, map[string]any{"has_private_key": false})
	})
	mux.HandleFunc("GET /api/settings/ssh-profiles", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		respond(w, 200, s.profileSummaries())
	})
	mux.HandleFunc("PUT /api/settings/ssh-profiles/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var input sshCredential
		if !decode(w, r, &input) {
			return
		}
		if err := s.saveProfile(r.PathValue("name"), input); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		respond(w, 200, s.profileSummaries()[r.PathValue("name")])
	})
	mux.HandleFunc("DELETE /api/settings/ssh-profiles/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		if err := s.removeProfile(r.PathValue("name")); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		respond(w, 200, map[string]bool{"deleted": true})
	})
	mux.HandleFunc("POST /api/settings/ssh-profiles/apply", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var input struct {
			Name  string   `json:"name"`
			Hosts []string `json:"hosts"`
		}
		if !decode(w, r, &input) {
			return
		}
		if err := s.applyProfile(input.Name, input.Hosts, registered); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		respond(w, 200, map[string]any{"name": input.Name, "nodes": len(input.Hosts)})
	})
	mux.HandleFunc("POST /api/settings/ssh/{host}/test", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		host := r.PathValue("host")
		address := addressFor(host)
		if address == "" {
			http.Error(w, "등록 노드 주소가 없습니다", 400)
			return
		}
		credential := s.get(host)
		if credential.User == "" {
			http.Error(w, "SSH 계정을 먼저 저장하세요", 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		v, err := probeNodeSSH(ctx, nodes, host, address, credential, root)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		respond(w, 200, map[string]any{"ssh_ok": v.SSH, "sudo_ok": v.Sudo, "message": v.Message, "port": v.Port})
	})
	mux.HandleFunc("GET /api/settings/ssh/{host}/host-key", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		address := addressFor(r.PathValue("host"))
		if address == "" {
			http.Error(w, "등록 노드 주소가 없습니다", 400)
			return
		}
		port := s.get(r.PathValue("host")).port()
		keys, err := scanHostKeys(address, port)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		respond(w, 200, map[string]any{"address": address, "port": port, "keys": keys})
	})
	mux.HandleFunc("PUT /api/settings/ssh/{host}/host-key", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		address := addressFor(r.PathValue("host"))
		if address == "" {
			http.Error(w, "등록 노드 주소가 없습니다", 400)
			return
		}
		var input struct {
			Fingerprint string `json:"fingerprint"`
		}
		if !decode(w, r, &input) {
			return
		}
		port := s.get(r.PathValue("host")).port()
		keys, err := scanHostKeys(address, port)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		for _, key := range keys {
			if key.Fingerprint == input.Fingerprint {
				if err := trustHostKey(key.Line); err != nil {
					http.Error(w, err.Error(), 500)
					return
				}
				respond(w, 200, map[string]string{"address": address, "fingerprint": key.Fingerprint})
				return
			}
		}
		http.Error(w, "서버 키 지문이 변경됐습니다. 다시 확인하세요", 409)
	})
}

func testSSHConnection(ctx context.Context, address string, credential sshCredential, remote ...string) ([]byte, error) {
	needsPassword := credential.SudoPassword != "" && len(remote) > 1 && remote[0] == "sudo" && remote[1] == "-n"
	remote = sudoRemoteArgs(credential, remote)
	args := []string{"-T", "-p", fmt.Sprint(credential.port()), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8", "--", credential.User + "@" + address}
	if credential.IdentityFile != "" {
		args = append([]string{"-i", credential.IdentityFile, "-o", "IdentitiesOnly=yes"}, args...)
	}
	name := "ssh"
	if credential.Password != "" && credential.IdentityFile == "" {
		name = "sshpass"
		args = []string{"-e", "ssh", "-T", "-p", fmt.Sprint(credential.port()), "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8", "--", credential.User + "@" + address}
	}
	cmd := exec.CommandContext(ctx, name, append(args, remote...)...)
	if credential.Password != "" {
		cmd.Env = append(os.Environ(), "SSHPASS="+credential.Password)
	}
	if needsPassword {
		cmd.Stdin = sudoCommandInput(credential, nil)
	}
	return cmd.CombinedOutput()
}

func sudoRemoteArgs(credential sshCredential, args []string) []string {
	if credential.SudoPassword != "" && len(args) > 1 && args[0] == "sudo" && args[1] == "-n" {
		return append([]string{"sudo", "-k", "-S", "-p", "''"}, args[2:]...)
	}
	return args
}

func sudoCommandInput(credential sshCredential, payload io.Reader) io.Reader {
	if payload == nil {
		payload = strings.NewReader("")
	}
	if credential.SudoPassword == "" {
		return payload
	}
	return io.MultiReader(strings.NewReader(credential.SudoPassword+"\n"), payload)
}

type scannedHostKey struct {
	Fingerprint string `json:"fingerprint"`
	Line        string `json:"-"`
}

func scanHostKeys(address string, port int) ([]scannedHostKey, error) {
	output, err := exec.Command("ssh-keyscan", "-T", "5", "-p", strconv.Itoa(port), "-t", "ed25519,rsa", address).Output()
	if err != nil {
		return nil, errors.New("SSH 호스트 키를 가져오지 못했습니다. 서버 경로·포트를 확인하세요")
	}
	keys := []scannedHostKey{}
	knownHost := address
	if port != 22 {
		knownHost = "[" + address + "]:" + strconv.Itoa(port)
	}
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 3 || parts[0] != knownHost {
			continue
		}
		cmd := exec.Command("ssh-keygen", "-lf", "-")
		cmd.Stdin = strings.NewReader(line + "\n")
		fingerprintOutput, e := cmd.Output()
		if e != nil {
			continue
		}
		fields := strings.Fields(string(fingerprintOutput))
		if len(fields) < 2 {
			continue
		}
		keys = append(keys, scannedHostKey{Fingerprint: fields[1], Line: line})
	}
	if len(keys) == 0 {
		return nil, errors.New("SSH 호스트 키를 확인할 수 없습니다")
	}
	return keys, nil
}

func trustHostKey(line string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, "known_hosts")
	current, _ := os.ReadFile(path)
	if strings.Contains(string(current), line+"\n") {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line + "\n")
	return err
}
