// Package securitypatch bridges reviewed patch jobs to a separate worker.
// It never grants execution from incident/autopilot approval or LLM output.
package securitypatch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var jobID = regexp.MustCompile(`^patch-[a-zA-Z0-9-]{1,60}$`)
var fingerprint = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Actor struct{ ID, Label, Role string }
type Target struct {
	Host    string `json:"host"`
	WorkKey string `json:"work_key"`
}
type PatchTarget struct {
	ID            string `json:"id"`
	NodeID        string `json:"nodeId"`
	WorkKeyDigest string `json:"workKeyDigest"`
}
type View struct {
	SchemaVersion    int           `json:"schemaVersion"`
	Available        bool          `json:"available"`
	ExecutionEnabled bool          `json:"executionEnabled"`
	ID               string        `json:"id"`
	PlanHash         string        `json:"planHash"`
	Status           string        `json:"status"`
	Mode             string        `json:"mode"`
	Targets          []PatchTarget `json:"targets"`
}
type Config struct {
	URL, ReadToken, ControlToken, StatePath string
	ExecutionEnabled                        bool
}
type Callbacks struct {
	Actor   func(*http.Request) Actor
	Resolve func([]PatchTarget) ([]Target, error)
	Acquire func(context.Context, string, string, string) (func(), error)
}
type grant struct {
	Scope     string    `json:"scope"`
	ExpiresAt time.Time `json:"expires_at"`
	Actor     string    `json:"actor"`
	ReceiptID string    `json:"receipt_id"`
}
type record struct {
	PlanHash string           `json:"plan_hash"`
	Status   string           `json:"status"`
	Targets  []Target         `json:"targets"`
	Grants   map[string]grant `json:"grants"`
	Audit    []audit          `json:"audit"`
}
type audit struct {
	At            time.Time `json:"at"`
	Action, Actor string
}
type disk struct {
	Version int                `json:"version"`
	Jobs    map[string]*record `json:"jobs"`
}
type Service struct {
	mu        sync.Mutex
	config    Config
	callbacks Callbacks
	client    *http.Client
	state     disk
	releases  map[string][]func()
	running   map[string]bool
	unlock    func()
	ctx       context.Context
	cancel    context.CancelFunc
	closed    bool
}

func New(cfg Config, callbacks Callbacks) (*Service, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{config: cfg, callbacks: callbacks, state: disk{Version: 1, Jobs: map[string]*record{}}, releases: map[string][]func(){}, running: map[string]bool{}, ctx: ctx, cancel: cancel}
	s.client = &http.Client{Timeout: 30 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect forbidden") }}
	if s.callbacks.Actor == nil {
		s.callbacks.Actor = func(*http.Request) Actor { return Actor{} }
	}
	if cfg.URL == "" {
		return s, nil
	}
	u, e := url.Parse(cfg.URL)
	if e != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		cancel()
		return nil, errors.New("invalid fixed worker URL")
	}
	ip := net.ParseIP(u.Hostname())
	loopback := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) || len(cfg.ReadToken) < 32 || cfg.ControlToken != "" && (len(cfg.ControlToken) < 32 || cfg.ReadToken == cfg.ControlToken) || cfg.ExecutionEnabled && cfg.ControlToken == "" || !filepath.IsAbs(cfg.StatePath) {
		cancel()
		return nil, errors.New("invalid worker transport or credentials")
	}
	if callbacks.Actor == nil || callbacks.Resolve == nil || callbacks.Acquire == nil {
		cancel()
		return nil, errors.New("missing controller boundaries")
	}
	if e = os.MkdirAll(filepath.Dir(cfg.StatePath), 0700); e != nil {
		cancel()
		return nil, e
	}
	parent, err := os.Lstat(filepath.Dir(cfg.StatePath))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 {
		cancel()
		return nil, errors.New("private writable controller directory required")
	}
	s.unlock, e = lockState(cfg.StatePath + ".lock")
	if e != nil {
		cancel()
		return nil, e
	}
	if b, err := readBounded(cfg.StatePath); err == nil {
		if json.Unmarshal(b, &s.state) != nil || s.state.Version != 1 || s.state.Jobs == nil {
			s.Close()
			return nil, errors.New("invalid patch controller state")
		}
	} else if !os.IsNotExist(err) {
		s.Close()
		return nil, err
	}
	ids := []string{}
	for id, r := range s.state.Jobs {
		if !jobID.MatchString(id) || r == nil || !fingerprint.MatchString(r.PlanHash) {
			s.Close()
			return nil, errors.New("invalid saved patch job")
		}
		if r.Status == "running" || r.Status == "needs-review" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		r := s.state.Jobs[id]
		ctx, stop := context.WithTimeout(s.ctx, 5*time.Second)
		releases, err := s.acquire(ctx, r.Targets)
		stop()
		if err != nil {
			s.Close()
			return nil, errors.New("cannot restore unresolved patch node fence")
		}
		s.releases[id] = releases
		r.Status = "needs-review"
	}
	return s, nil
}
func readBounded(file string) ([]byte, error) {
	st, e := os.Lstat(file)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Size() > 2<<20 || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private regular state file required")
	}
	f, e := os.Open(file)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 2<<20+1))
	if len(b) > 2<<20 {
		return nil, errors.New("state too large")
	}
	return b, e
}
func (s *Service) saveLocked() error {
	b, e := json.Marshal(s.state)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(s.config.StatePath+".new", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	if e = os.Rename(s.config.StatePath+".new", s.config.StatePath); e != nil {
		return e
	}
	return syncParent(s.config.StatePath)
}
func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.cancel()
	for id := range s.releases {
		s.releaseLocked(id)
	}
	if s.unlock != nil {
		s.unlock()
	}
}
func (s *Service) acquire(ctx context.Context, targets []Target) ([]func(), error) {
	items := append([]Target(nil), targets...)
	sort.Slice(items, func(i, j int) bool { return items[i].WorkKey < items[j].WorkKey })
	out := []func(){}
	seen := map[string]bool{}
	for _, t := range items {
		if t.Host == "" || t.WorkKey == "" || seen[t.WorkKey] {
			continue
		}
		seen[t.WorkKey] = true
		release, e := s.callbacks.Acquire(ctx, t.Host, t.WorkKey, "security-patching")
		if e != nil {
			for i := len(out) - 1; i >= 0; i-- {
				out[i]()
			}
			return nil, e
		}
		out = append(out, release)
	}
	if len(out) == 0 {
		return nil, errors.New("no registered patch targets")
	}
	return out, nil
}
func (s *Service) releaseLocked(id string) {
	for i := len(s.releases[id]) - 1; i >= 0; i-- {
		s.releases[id][i]()
	}
	delete(s.releases, id)
}
func scope(hash string, targets []Target) string {
	sorted := append([]Target(nil), targets...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].WorkKey < sorted[j].WorkKey })
	b, _ := json.Marshal(struct {
		Hash    string
		Targets []Target
	}{hash, sorted})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func signedTargetsMatch(planned []PatchTarget, resolved []Target) bool {
	if len(planned) != len(resolved) {
		return false
	}
	for i, t := range planned {
		h := sha256.Sum256([]byte(resolved[i].WorkKey))
		if t.NodeID == "" || t.NodeID != resolved[i].Host || t.WorkKeyDigest != hex.EncodeToString(h[:]) {
			return false
		}
	}
	return true
}
func (s *Service) rpc(ctx context.Context, method, route string, input any, control bool) (json.RawMessage, error) {
	if s.config.URL == "" {
		return nil, errors.New("worker not configured")
	}
	var body io.Reader
	if input != nil {
		b, _ := json.Marshal(input)
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(s.config.URL, "/")+route, body)
	if e != nil {
		return nil, e
	}
	token := s.config.ReadToken
	if control {
		token = s.config.ControlToken
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	r, e := s.client.Do(req)
	if e != nil {
		return nil, e
	}
	defer r.Body.Close()
	limit := int64(2 << 20)
	if method == "GET" && strings.HasPrefix(route, "/v1/openscap/scans/") { limit = 16 << 20 }
	b, e := io.ReadAll(io.LimitReader(r.Body, limit+1))
	acceptedScan := method == "POST" && route == "/v1/openscap/scans" && r.StatusCode == http.StatusAccepted
	if e != nil || int64(len(b)) > limit || !json.Valid(b) || (r.StatusCode != 200 && !acceptedScan) {
		return nil, errors.New("worker response unavailable")
	}
	return b, nil
}
func (s *Service) view(ctx context.Context, id string) (View, json.RawMessage, error) {
	route := "/v1/patches/" + id
	if id != "latest" && !jobID.MatchString(id) {
		return View{}, nil, errors.New("invalid job ID")
	}
	b, e := s.rpc(ctx, "GET", route, nil, false)
	if e != nil {
		return View{}, nil, e
	}
	var v View
	if json.Unmarshal(b, &v) != nil || v.SchemaVersion != 1 || v.ExecutionEnabled || v.Available && (!jobID.MatchString(v.ID) || !fingerprint.MatchString(v.PlanHash) || len(v.Targets) == 0 || len(v.Targets) > 6) {
		return View{}, nil, errors.New("invalid worker job contract")
	}
	if id != "latest" && v.ID != id {
		return View{}, nil, errors.New("worker job mismatch")
	}
	return v, b, nil
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		respond(w, 400, map[string]string{"error": "invalid reviewed request"})
		return false
	}
	return true
}

type request struct {
	PlanHash string `json:"planHash"`
	Action   string `json:"action,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/security-patches", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		jobs := map[string]any{}
		for id, v := range s.state.Jobs {
			approvals := map[string]any{}
			for action, g := range v.Grants {
				approvals[action] = map[string]any{"expires_at": g.ExpiresAt, "actor": g.Actor}
			}
			jobs[id] = map[string]any{"status": v.Status, "planHash": v.PlanHash, "audit": v.Audit, "running": s.running[id], "approvals": approvals}
		}
		respond(w, 200, map[string]any{"configured": s.config.URL != "", "controls_enabled": s.config.ControlToken != "", "execution_enabled": s.config.ExecutionEnabled && s.config.URL != "", "manual_approval": true, "jobs": jobs})
	})
	mux.HandleFunc("GET /api/security-patches/latest", func(w http.ResponseWriter, r *http.Request) {
		if s.config.URL == "" {
			respond(w, 200, map[string]any{"schemaVersion": 1, "available": false, "executionEnabled": false})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		_, b, e := s.view(ctx, "latest")
		if e != nil {
			respond(w, 503, map[string]string{"error": "patch worker unavailable"})
			return
		}
		respond(w, 200, b)
	})
	mux.HandleFunc("GET /api/security-inspection", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		b, e := s.rpc(ctx, "GET", "/v1/inspection", nil, false)
		if e != nil {
			respond(w, 503, map[string]string{"error": "inspection worker unavailable"})
			return
		}
		var v struct {
			SchemaVersion    int  `json:"schemaVersion"`
			ExecutionEnabled bool `json:"executionEnabled"`
		}
		if json.Unmarshal(b, &v) != nil || v.SchemaVersion != 2 || v.ExecutionEnabled {
			respond(w, 503, map[string]string{"error": "invalid inspection contract"})
			return
		}
		respond(w, 200, b)
	})
	mux.HandleFunc("GET /api/security-patches/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		_, b, e := s.view(ctx, r.PathValue("id"))
		if e != nil {
			respond(w, 503, map[string]string{"error": "patch worker unavailable"})
			return
		}
		respond(w, 200, b)
	})
	for _, action := range []string{"approval", "apply", "rollback", "reconcile"} {
		action := action
		mux.HandleFunc("POST /api/security-patches/{id}/"+action, func(w http.ResponseWriter, r *http.Request) {
			actor := s.callbacks.Actor(r)
			if actor.Role != "admin" || actor.ID == "" {
				respond(w, 403, map[string]string{"error": "administrator patch permission required"})
				return
			}
			var input request
			if !decode(w, r, &input) {
				return
			}
			if s.config.URL == "" {
				respond(w, 409, map[string]string{"error": "patch worker not configured"})
				return
			}
			if action != "approval" && action != "reconcile" && !s.config.ExecutionEnabled {
				respond(w, 403, map[string]string{"error": "patch execution disabled"})
				return
			}
			id := r.PathValue("id")
			if !jobID.MatchString(id) || !fingerprint.MatchString(input.PlanHash) {
				respond(w, 400, map[string]string{"error": "invalid patch identity"})
				return
			}
			if action == "approval" {
				s.approve(w, r, id, input, actor)
			} else if action == "reconcile" {
				s.reconcile(w, r, id, input, actor)
			} else {
				s.start(w, r, id, action, input, actor)
			}
		})
	}
}
func (s *Service) approve(w http.ResponseWriter, r *http.Request, id string, input request, actor Actor) {
	if s.config.ControlToken == "" {
		respond(w, 403, map[string]string{"error": "read-only worker connection"})
		return
	}
	if input.Action != "apply" && input.Action != "rollback" || strings.TrimSpace(input.Reason) == "" || len(input.Reason) > 300 {
		respond(w, 400, map[string]string{"error": "explicit patch action and reason required"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[id] || s.closed {
		respond(w, 409, map[string]string{"error": "patch job busy"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	v, _, e := s.view(ctx, id)
	if e != nil || v.PlanHash != input.PlanHash {
		respond(w, 409, map[string]string{"error": "patch plan changed or unavailable"})
		return
	}
	targets, e := s.callbacks.Resolve(v.Targets)
	if e != nil || !signedTargetsMatch(v.Targets, targets) {
		respond(w, 409, map[string]string{"error": "registered patch targets required"})
		return
	}
	if old := s.state.Jobs[id]; old != nil {
		if old.PlanHash != v.PlanHash {
			respond(w, 409, map[string]string{"error": "saved plan changed"})
			return
		}
		if scope(v.PlanHash, old.Targets) != scope(v.PlanHash, targets) {
			respond(w, 409, map[string]string{"error": "saved node scope changed; a new plan is required"})
			return
		}
		if old.Status == "needs-review" && (input.Action != "rollback" || scope(v.PlanHash, old.Targets) != scope(v.PlanHash, targets)) {
			respond(w, 409, map[string]string{"error": "unresolved patch requires original-scope rollback review"})
			return
		}
	}
	b, e := s.rpc(ctx, "POST", "/v1/patches/"+id+"/approval", map[string]string{"planHash": v.PlanHash, "action": input.Action, "actor": actor.Label + " (" + actor.ID + ")", "reason": input.Reason}, true)
	var receipt struct {
		Receipt struct {
			ID        string    `json:"id"`
			Action    string    `json:"action"`
			ExpiresAt time.Time `json:"expiresAt"`
		} `json:"receipt"`
	}
	if e != nil || json.Unmarshal(b, &receipt) != nil || receipt.Receipt.ID == "" || receipt.Receipt.Action != input.Action || !receipt.Receipt.ExpiresAt.After(time.Now()) {
		respond(w, 409, map[string]string{"error": "worker approval unavailable"})
		return
	}
	rec := s.state.Jobs[id]
	if rec == nil {
		rec = &record{PlanHash: v.PlanHash, Status: "approved", Targets: targets, Grants: map[string]grant{}}
		s.state.Jobs[id] = rec
	}
	if rec.Grants == nil {
		rec.Grants = map[string]grant{}
	}
	rec.Grants[input.Action] = grant{Scope: scope(v.PlanHash, targets), ExpiresAt: receipt.Receipt.ExpiresAt, Actor: actor.ID, ReceiptID: receipt.Receipt.ID}
	rec.Audit = append(rec.Audit, audit{At: time.Now().UTC(), Action: input.Action + "-approved", Actor: actor.ID})
	if e = s.saveLocked(); e != nil {
		delete(rec.Grants, input.Action)
		respond(w, 500, map[string]string{"error": "controller approval persistence failed"})
		return
	}
	respond(w, 200, b)
}
func (s *Service) start(w http.ResponseWriter, r *http.Request, id, action string, input request, actor Actor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[id] || s.closed {
		respond(w, 409, map[string]string{"error": "patch job busy"})
		return
	}
	for other, record := range s.state.Jobs {
		if other != id && (record.Status == "running" || record.Status == "needs-review") {
			respond(w, 409, map[string]string{"error": "another unresolved patch job holds node fences"})
			return
		}
	}
	rec := s.state.Jobs[id]
	if rec == nil || rec.PlanHash != input.PlanHash {
		respond(w, 409, map[string]string{"error": "separate patch approval required"})
		return
	}
	g, ok := rec.Grants[action]
	if !ok || !g.ExpiresAt.After(time.Now()) {
		respond(w, 409, map[string]string{"error": "patch approval missing or expired"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	v, _, e := s.view(ctx, id)
	if e != nil || v.PlanHash != rec.PlanHash || v.Mode != "operator" {
		respond(w, 409, map[string]string{"error": "operator patch plan unavailable"})
		return
	}
	capabilities, capErr := s.rpc(ctx, "GET", "/v1/capabilities", nil, false)
	var caps struct {
		ExecutionEnabled bool `json:"executionEnabled"`
	}
	if capErr != nil || json.Unmarshal(capabilities, &caps) != nil || !caps.ExecutionEnabled {
		respond(w, 409, map[string]string{"error": "worker execution not activated"})
		return
	}
	targets, e := s.callbacks.Resolve(v.Targets)
	if e != nil || !signedTargetsMatch(v.Targets, targets) || scope(v.PlanHash, targets) != g.Scope {
		respond(w, 409, map[string]string{"error": "registered node scope changed"})
		return
	}
	if action == "apply" && v.Status != "approved" {
		respond(w, 409, map[string]string{"error": "patch is not awaiting execution"})
		return
	}
	rec.Status = "running"
	rec.Targets = targets
	rec.Audit = append(rec.Audit, audit{At: time.Now().UTC(), Action: action + "-queued", Actor: actor.ID})
	if s.saveLocked() != nil {
		rec.Status = "needs-review"
		respond(w, 500, map[string]string{"error": "job persistence failed"})
		return
	}
	s.running[id] = true
	go s.execute(id, action, input.PlanHash)
	respond(w, 202, map[string]any{"queued": true, "id": id, "manual_approval": true})
}
func (s *Service) execute(id, action, hash string) {
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Minute)
	defer cancel()
	s.mu.Lock()
	rec := s.state.Jobs[id]
	targets := append([]Target(nil), rec.Targets...)
	held := len(s.releases[id]) > 0
	s.mu.Unlock()
	if !held {
		releases, e := s.acquire(ctx, targets)
		if e != nil {
			s.finish(id, "needs-review")
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			for _, release := range releases {
				release()
			}
			return
		}
		s.releases[id] = releases
		s.mu.Unlock()
	}
	// Registry and grant are rechecked after waiting for the shared node gate.
	v, _, e := s.view(ctx, id)
	s.mu.Lock()
	rec = s.state.Jobs[id]
	g := rec.Grants[action]
	s.mu.Unlock()
	if e != nil || v.PlanHash != hash || !g.ExpiresAt.After(time.Now()) {
		s.finish(id, "needs-review")
		return
	}
	current, e := s.callbacks.Resolve(v.Targets)
	if e != nil || !signedTargetsMatch(v.Targets, current) || scope(hash, current) != g.Scope {
		s.finish(id, "needs-review")
		return
	}
	_, e = s.rpc(ctx, "POST", "/v1/patches/"+id+"/"+action, map[string]string{"planHash": hash, "receiptId": g.ReceiptID}, true)
	if e != nil {
		s.finish(id, "needs-review")
		return
	}
	v, _, e = s.view(ctx, id)
	expected := "completed"
	if action == "rollback" {
		expected = "rolled-back"
	}
	if e != nil || v.Status != expected || v.PlanHash != hash {
		s.finish(id, "needs-review")
		return
	}
	s.finish(id, expected)
}
func (s *Service) finish(id, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	rec := s.state.Jobs[id]
	rec.Status = status
	rec.Audit = append(rec.Audit, audit{At: time.Now().UTC(), Action: status, Actor: "worker"})
	delete(s.running, id)
	if s.saveLocked() != nil {
		rec.Status = "needs-review"
		return
	}
	if status == "completed" || status == "rolled-back" {
		s.releaseLocked(id)
	}
}
func (s *Service) reconcile(w http.ResponseWriter, r *http.Request, id string, input request, actor Actor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.state.Jobs[id]
	if rec == nil || rec.PlanHash != input.PlanHash || s.running[id] {
		respond(w, 409, map[string]string{"error": "job unavailable or running"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	v, _, e := s.view(ctx, id)
	if e != nil || v.PlanHash != rec.PlanHash {
		respond(w, 409, map[string]string{"error": "worker verification still requires review"})
		return
	}
	if v.Status != "completed" && v.Status != "rolled-back" {
		if v.Status != "approved" && v.Status != "awaiting-approval" {
			respond(w, 409, map[string]string{"error": "worker verification still requires review"})
			return
		}
		b, err := s.rpc(ctx, "POST", "/v1/patches/"+id+"/verify-original", map[string]string{"planHash": rec.PlanHash}, true)
		var proof struct {
			VerifiedOriginal bool   `json:"verifiedOriginal"`
			PlanHash         string `json:"planHash"`
		}
		if err != nil || json.Unmarshal(b, &proof) != nil || !proof.VerifiedOriginal || proof.PlanHash != rec.PlanHash {
			respond(w, 409, map[string]string{"error": "original state not verified"})
			return
		}
		rec.Status = "cancelled-no-change"
		rec.Grants = map[string]grant{}
	} else {
		rec.Status = v.Status
	}
	rec.Audit = append(rec.Audit, audit{At: time.Now().UTC(), Action: "reconciled", Actor: actor.ID})
	if s.saveLocked() != nil {
		rec.Status = "needs-review"
		respond(w, 500, map[string]string{"error": "reconciliation persistence failed"})
		return
	}
	s.releaseLocked(id)
	respond(w, 200, map[string]any{"verified": true, "status": rec.Status})
}

func (s *Service) String() string {
	return fmt.Sprintf("patch-controller(configured=%t)", s.config.URL != "")
}
