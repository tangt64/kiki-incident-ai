package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/core"
)

//go:embed rotation_repair.py
var rotationProgram string

type rotationResult struct {
	Defaults  string `json:"defaults,omitempty"`
	Retained  string `json:"retained,omitempty"`
	Previous  string `json:"previous,omitempty"`
	Remaining string `json:"remaining,omitempty"`
	State     string `json:"state"`
	Keep      string `json:"keep,omitempty"`
	Remove    string `json:"remove,omitempty"`
	Log       string `json:"log,omitempty"`
	Digest    string `json:"digest,omitempty"`
	Backup    string `json:"backup,omitempty"`
	Ticket    string `json:"ticket,omitempty"`
}
type rotationTicket struct {
	partial, later                                             bool
	actor, id, host, node, address, user, key, version, digest string
	port                                                       int
	seen, expires                                              time.Time
}
type rotationHandler struct {
	c       *conversationCoordinator
	mu      sync.Mutex
	pending map[string]rotationTicket
	run     func(context.Context, string, sshCredential, string, bool) (rotationResult, error)
}

func rotationSSH(ctx context.Context, address string, cred sshCredential, digest string, later bool) (rotationResult, error) {
	var out rotationResult
	// sudo가 비밀번호를 읽지 않는 정책에서도 인증 입력과 실행 코드를 분리한다.
	script := rotationProgram
	if later {
		script = strings.Replace(script, "KEEP_LATER = False", "KEEP_LATER = True", 1)
	}
	program := base64.StdEncoding.EncodeToString([]byte(script))
	args := []string{"sudo", "-n", "python3", "-I", "-c", "'import base64;exec(base64.b64decode(\"" + program + "\"))'"}
	if digest != "" {
		if !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(digest) {
			return out, errors.New("invalid digest")
		}
		args = append(args, digest)
	}
	cmd := obsSSHCommand(ctx, observabilityBundle{Address: address, credential: cred}, args...)

	raw, err := cmd.Output()
	if err != nil || json.Unmarshal(raw, &out) != nil || out.State == "" {
		return out, errors.New("원격 설정 검사 응답 없음")
	}
	return out, nil
}
func (h *rotationHandler) target(id, actor string) (rotationTicket, sshCredential, error) {
	c := h.c
	i, ok := c.store.Get(id)
	p := c.automation.get()
	if !ok || i.Status == "resolved" || i.Unit != "logrotate.service" || i.Demo || i.ClusterProvider != "" || i.SecurityRule != nil || !p.Enabled || !p.policyAuthorized() || p.allows(i, time.Now()) != nil || !c.runbooks.execution {
		return rotationTicket{}, sshCredential{}, errors.New("활성 정책과 허용된 로그 순환 장애가 필요합니다")
	}
	address, cred, err := liveDemoTarget(c.store, c.runbooks.credentials, i.Host)
	var generation string
	for _, n := range c.store.Nodes() {
		if n.Host == i.Host && core.IncidentMatchesNode(i, n) && n.Address == address {
			generation = n.NodeID
			break
		}
	}
	if generation == "" {
		return rotationTicket{}, sshCredential{}, errors.New("노드 등록 확인 필요")
	}
	return rotationTicket{actor: actor, id: i.ID, host: i.Host, node: generation, address: address, user: cred.User, key: cred.KeyFingerprint, port: cred.port(), version: p.PolicyVersion, seen: i.LastSeen}, cred, err
}
func (h *rotationHandler) serve(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Later         bool   `json:"keep_later"`
		ConfirmPolicy bool   `json:"confirm_policy"`
		ID            string `json:"id"`
		Ticket        string `json:"ticket"`
		Approve       bool   `json:"approve"`
	}
	if !decode(w, r, &input) {
		return
	}
	actor := serviceRecoveryActor(r)
	apply := input.Approve
	fail := func(msg string) { http.Error(w, msg, 409) }
	if (input.Ticket != "") != apply {
		fail("변경안 확인과 명시적 승인이 필요합니다")
		return
	}
	t, _, err := h.target(input.ID, actor)
	if err != nil {
		fail("대상과 실행 정책을 확인하세요")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	release, err := h.c.store.AcquireNodeWork(ctx, t.host, fmt.Sprintf("%s:%d", t.address, t.port), "logrotate-config")
	if err != nil {
		fail("노드 잠금 대기 실패")
		return
	}
	defer release()
	current, cred, err := h.target(input.ID, actor)
	if err != nil || current != t || h.c.runbooks.storage.guard() != nil {
		fail("대상·정책 변경 또는 저장 공간 확인 필요")
		return
	}
	digest := ""
	if apply {
		h.mu.Lock()
		old, ok := h.pending[input.Ticket]
		delete(h.pending, input.Ticket)
		h.mu.Unlock()
		digest = old.digest
		valid := ok && time.Now().Before(old.expires) && digest != "" && old.partial == input.ConfirmPolicy && old.later == input.Later
		old.partial = false
		old.later = false
		old.digest = ""
		old.expires = time.Time{}
		if !valid || old != current {
			fail("승인 만료 또는 근거 변경 · 다시 미리보기 하세요")
			return
		}
	}
	remote := h.c.runbooks.taskRemote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	state, err := remote(ctx, t.address, cred, "systemctl", "show", "logrotate.service", "--property=ActiveState", "--value")
	if err != nil || strings.TrimSpace(string(state)) != "failed" {
		fail("로그 순환 서비스 실패 상태를 다시 확인할 수 없습니다")
		return
	}
	if next, latest, e := h.target(input.ID, actor); e != nil || next != t || latest != cred || ctx.Err() != nil {
		fail("승인 대상 변경")
		return
	}
	// 승인된 적용은 브라우저 연결이 끊겨도 원격 검증과 복구가 끝나도록 한다.
	if apply {
		if _, err := h.c.store.AddAgentMessage(core.AgentMessage{RoundID: "rotation-" + input.ID, Role: "auditor", Host: t.host, IncidentID: t.id, Text: actor + " · 로그 순환 중복 정의 정리 승인 · " + digest[:12], Source: "coordination"}); err != nil {
			fail("승인 기록 저장 실패")
			return
		}
		var done context.CancelFunc
		ctx, done = context.WithTimeout(context.Background(), 60*time.Second)
		defer done()
	}
	out, err := h.run(ctx, t.address, cred, digest, input.Later)
	if err != nil {
		out = rotationResult{State: "unknown"}
	}
	out.Ticket = ""
	if !apply && out.State == "preview" && regexp.MustCompile("^[a-f0-9]{64}$").MatchString(out.Digest) {
		var nonce [24]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			fail("승인 식별자 생성 실패")
			return
		}
		out.Ticket = hex.EncodeToString(nonce[:])
		t.expires = time.Now().Add(5 * time.Minute)
		t.digest = out.Digest
		t.partial = out.Remaining != ""
		t.later = input.Later
		h.mu.Lock()
		for k, v := range h.pending {
			if time.Now().After(v.expires) || v.id == t.id && v.actor == actor {
				delete(h.pending, k)
			}
		}
		h.pending[out.Ticket] = t
		h.mu.Unlock()
	}
	if apply {
		exit := 1
		if out.State == "verified" {
			exit = 0
		}
		msg := fmt.Sprintf("로그 순환 설정 검증 · %s · 백업 %s", out.State, out.Backup)
		if err := h.c.store.RecordRunbook(t.id, core.RunbookRun{At: time.Now().UTC(), Mode: "config-repair", Runbook: "logrotate-duplicate", Target: t.host, Fingerprint: digest, ExitCode: exit, Output: msg}); err != nil {
			msg += " · 실행 기록 저장 실패"
			w.Header().Set("X-Audit-Error", "1")
		}
		h.c.sayWithSource("rotation-"+t.id, "auditor", t.host, t.id, msg, "verification", "")
	}
	out.Digest = ""
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, out)
}
func (c *conversationCoordinator) registerRotation(mux *http.ServeMux, root string) {
	h := &rotationHandler{c: c, pending: map[string]rotationTicket{}, run: rotationSSH}
	mux.HandleFunc("POST /api/autopilot/rotation-repair", func(w http.ResponseWriter, r *http.Request) {
		if root == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "관리자 전용", 403)
			return
		}
		h.serve(w, r)
	})
}
