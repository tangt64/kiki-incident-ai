package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"strings"
	"time"
)

func registerNodeReadiness(mux *http.ServeMux, store *core.Store, credentials *sshCredentialStore, root string) {
	registerComponentProbe(mux, store, credentials, root)
	mux.HandleFunc("GET /api/nodes/readiness", func(w http.ResponseWriter, r *http.Request) {
		values := store.Readiness()
		for _, node := range store.Nodes() {
			v := values[node.Host]
			if !readinessMatches(v, node.Address, credentials.get(node.Host), root) {
				v.SSH = false
				v.Sudo = false
				v.At = time.Time{}
				v.Message = "현재 SSH 설정으로 연결 검증이 필요합니다"
			}
			v.Journal = false
			for _, e := range store.RecentNodeEvidence(node.Host, 30) {
				if strings.HasPrefix(e.Source, "gatewayd:") || strings.Contains(e.Source, "journal") {
					v.Journal = true
					break
				}
			}
			for _, check := range store.Inspections(node.Host, 1) {
				v.Metrics = len(check.Metrics) > 0 && time.Since(check.At) < 3*time.Minute
				v.MetricsAt = check.At
			}
			values[node.Host] = v
		}
		respond(w, 200, values)
	})
	mux.HandleFunc("POST /api/nodes/{host}/readiness", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "administrator token required", 403)
			return
		}
		host := r.PathValue("host")
		address, credential, err := liveDemoTarget(store, credentials, host)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		v, err := probeNodeSSH(ctx, store, host, address, credential, root)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		respond(w, 200, v)
	})
}

func readinessIdentity(address string, credential sshCredential, root string) string {
	h := hmac.New(sha256.New, []byte(root))
	data, _ := json.Marshal(struct {
		Address    string
		Credential sshCredential
	}{address, credential})
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}
func readinessMatches(v core.NodeReadiness, address string, credential sshCredential, root string) bool {
	return v.CredentialID != "" && v.Address == address && v.Port == credential.port() && hmac.Equal([]byte(v.CredentialID), []byte(readinessIdentity(address, credential, root)))
}
func probeNodeSSH(ctx context.Context, store *core.Store, host, address string, credential sshCredential, root string) (core.NodeReadiness, error) {
	v := core.NodeReadiness{At: time.Now().UTC(), Address: address, Port: credential.port(), CredentialID: readinessIdentity(address, credential, root)}
	output, err := testSSHConnection(ctx, address, credential, "true")
	v.SSH = err == nil
	if v.SSH {
		output, err = testSSHConnection(ctx, address, credential, "sudo", "-n", "true")
		v.Sudo = err == nil
	}
	v.Message = "SSH 연결·비대화형 sudo 검증 완료"
	if err != nil {
		if !v.SSH && strings.Contains(string(output), "command_not_allowed") {
			v.Message = "SSH 키 인증은 성공했지만 서버가 이 키의 명령 실행을 제한합니다. 일반 SSH 명령을 허용하는 키가 필요합니다."
		} else if !v.SSH && strings.Contains(string(output), "Permission denied") {
			v.Message = "SSH 인증 실패: 계정·포트·키 또는 SSH 비밀번호를 확인하세요. sudo 암호는 SSH 로그인에 사용되지 않습니다."
		} else if v.SSH && strings.Contains(string(output), "a password is required") {
			v.Message = "SSH 연결 성공 · sudo 비밀번호가 필요합니다. 노드 SSH 설정에서 sudo 암호를 저장한 뒤 다시 검증하세요."
		} else {
			v.Message = limitOutput(output, err)
		}
	}
	return v, store.SaveReadiness(host, v)
}
