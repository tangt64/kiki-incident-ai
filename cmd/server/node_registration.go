package main

import (
	"crypto/subtle"
	"kiki-incident-ai/internal/core"
	"net/http"
	"time"
)

type nodeRegistration struct {
	Host         string       `json:"host"`
	Address      string       `json:"address"`
	Configured   bool         `json:"configured"`
	User         string       `json:"user"`
	Port         int          `json:"port"`
	AuthMethod   string       `json:"auth_method"`
	SudoPassword bool         `json:"sudo_password_configured"`
	Profile      string       `json:"profile"`
	Connection   string       `json:"connection"`
	CheckedAt    time.Time    `json:"checked_at"`
	Message      string       `json:"message"`
	Installation *nodeInstall `json:"installation,omitempty"`
}

func registerNodeRegistration(mux *http.ServeMux, store *core.Store, credentials *sshCredentialStore, installer *nodeInstaller, root string) {
	mux.HandleFunc("GET /api/nodes/registrations", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "administrator token required", 403)
			return
		}
		checks := store.Readiness()
		result := []nodeRegistration{}
		for _, node := range store.Nodes() {
			if !node.Registered {
				continue
			}
			c := credentials.get(node.Host)
			v := checks[node.Host]
			row := nodeRegistration{Host: node.Host, Address: node.Address, Configured: c.User != "", User: c.User, Port: c.port(), Profile: credentials.profileFor(node.Host), Connection: "unverified", AuthMethod: "미설정", SudoPassword: c.SudoPassword != ""}
			if row.Configured {
				row.AuthMethod = "SSH 키"
				if c.IdentityFile != "" {
					row.AuthMethod = "노드 전용 SSH 키 (저장됨)"
				} else if c.Password != "" {
					row.AuthMethod = "비밀번호 (저장됨)"
				}
			}
			if readinessMatches(v, node.Address, c, root) {
				row.CheckedAt = v.At
				row.Message = v.Message
				row.Connection = "failed"
				if v.SSH {
					row.Connection = "sudo_required"
					if v.Sudo {
						row.Connection = "verified"
					}
				}
			}
			installer.mu.Lock()
			if job, ok := installer.jobs[node.Host]; ok && job.Address == node.Address {
				copy := job
				row.Installation = &copy
			}
			installer.mu.Unlock()
			result = append(result, row)
		}
		respond(w, 200, result)
	})
}
