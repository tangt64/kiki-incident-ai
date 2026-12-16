package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/knowledge"
	"kiki-incident-ai/internal/universal"
)

//go:embed universal_systemd.py
var universalSystemdScript string

type universalRuntime struct {
	mu         sync.Mutex
	policy     universal.Policy
	approvedBy string
	path       string
	engine     *universal.Engine
	observer   *serviceObserver
	clusters   *clusterRegistry
	automation *automationSettings
	llm        *llmSettings
	execution  bool
	cancel     context.CancelFunc
	job        bool
	lastError  string
	knowledge  *knowledge.Service
}
type universalDisk struct {
	Policy     universal.Policy `json:"policy"`
	ApprovedBy string           `json:"approved_by"`
	Ledger     universal.Ledger `json:"ledger"`
}

func writeUniversal(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) > 8<<20 {
		return errors.New("universal state exceeds safe persistence limit")
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".universal-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = protectSSHCredentialFile(f); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func newUniversalRuntime(path string, observer *serviceObserver, clusters *clusterRegistry, automation *automationSettings, llm *llmSettings) (*universalRuntime, error) {
	u := &universalRuntime{path: path, observer: observer, clusters: clusters, automation: automation, llm: llm, execution: os.Getenv("INCIDENT_UNIVERSAL_EXECUTION_ENABLED") == "true", policy: universal.Policy{IntervalSeconds: 60, CooldownSeconds: 300, Targets: []string{}, RepairPatterns: []string{}}}
	var disk universalDisk
	if data, err := os.ReadFile(path); err == nil {
		if len(data) > 8<<20 || json.Unmarshal(data, &disk) != nil || disk.Policy.Validate() != nil || disk.Ledger.SchemaVersion > 2 {
			return nil, errors.New("invalid universal state")
		}
		u.policy = disk.Policy
		u.approvedBy = disk.ApprovedBy
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	u.engine = &universal.Engine{Targets: u.targets, Policy: u.get, ExecutionAllowed: u.permits, Planner: universalPlanner{u}, Providers: map[string]universal.Provider{"linux": universalLinux{u}, "kubernetes": universalCloud{u}, "openstack": universalCloud{u}}}
	u.engine.Restore(disk.Ledger)
	u.engine.OnRecord = u.publish
	u.engine.Save = func(l universal.Ledger) error {
		u.mu.Lock()
		defer u.mu.Unlock()
		return writeUniversal(u.path, universalDisk{u.policy, u.approvedBy, l})
	}
	return u, nil
}

func (u *universalRuntime) publish(r universal.Record) {
	if !u.current(r.Resource.Target) {
		return
	}
	publicResource := r.Resource
	publicResource.Target.Scope = ""
	round := "universal-" + publicResource.Key()
	contextHash := universalBinding([]string{r.State, r.Reason})
	previous := u.observer.store.RecentAgentMessages(100)
	for i := len(previous) - 1; i >= 0; i-- {
		m := previous[i]
		if m.Source == "universal" && m.RoundID == round {
			if m.ContextHash == contextHash {
				return
			}
			break
		}
	}
	host := ""
	incidentID := ""
	if r.Resource.Target.Provider == "linux" {
		host = strings.TrimPrefix(r.Resource.Target.ID, "node:")
		if len(r.Evidence) > 0 && r.Evidence[0].State == "failed" && universalUnit.MatchString(r.Resource.Name) {
			event, _ := json.Marshal(map[string]any{"__REALTIME_TIMESTAMP": strconv.FormatInt(r.Evidence[0].At.UnixMicro(), 10), "_HOSTNAME": host, "_SYSTEMD_UNIT": r.Resource.Name, "PRIORITY": "3", "MESSAGE": "Universal observer: failed service observed; current investigation state=" + r.State + ". Runtime recovery and root-cause resolution are separate."})
			if _, err := u.observer.store.Ingest(strings.NewReader(string(event)+"\n"), "universal-observation", host, 1); err == nil {
				_, _ = u.observer.store.Correlate()
				for _, i := range u.observer.store.List() {
					if i.Host == host && i.Unit == r.Resource.Name && i.Status != "resolved" {
						incidentID = i.ID
						break
					}
				}
			}
		}
	}
	text := "범용 운영 에이전트 · " + r.Resource.Target.ID + " · " + r.Resource.Name + "\n상태: " + r.State + " · " + r.Reason
	if r.State == "recovered" {
		text += "\n재시작 후 systemd 활성 상태 2회 확인. 애플리케이션 기능·근본 원인 해결은 별도 검증이 필요하며 RAG 검증 지식으로 자동 승인하지 않습니다."
	}
	_, _ = u.observer.store.AddAgentMessage(core.AgentMessage{RoundID: round, Role: "inspector", AgentName: "범용 운영 에이전트", Source: "universal", ContextHash: contextHash, Host: host, IncidentID: incidentID, Text: text})
}
func (u *universalRuntime) get() universal.Policy {
	u.mu.Lock()
	defer u.mu.Unlock()
	p := u.policy
	p.Targets = append([]string{}, p.Targets...)
	p.RepairPatterns = append([]string{}, p.RepairPatterns...)
	return p
}
func universalBinding(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (u *universalRuntime) targets() []universal.Target {
	out := []universal.Target{}
	for _, n := range u.observer.store.Nodes() {
		if !n.Registered {
			continue
		}
		// Missing credentials are visible as a discovery failure, never a silently
		// omitted or healthy registered node.
		c, _ := u.observer.credentials.serviceCredential(n.Host, "")
		out = append(out, universal.Target{ID: "node:" + n.Host, Provider: "linux", Scope: universalBinding([]string{n.Address, credentialBinding(c)})})
	}
	if u.clusters != nil {
		u.clusters.mu.Lock()
		defer u.clusters.mu.Unlock()
		for _, c := range u.clusters.items {
			v := c
			v.Nodes = nil
			v.LastSync = time.Time{}
			v.LastError = ""
			out = append(out, universal.Target{ID: "cluster:" + c.ID, Provider: c.Provider, Scope: universalBinding(v)})
		}
	}
	return out
}
func (u *universalRuntime) current(t universal.Target) bool { return slices.Contains(u.targets(), t) }
func (u *universalRuntime) permits(r universal.Resource) bool {
	if !u.execution || !u.current(r.Target) {
		return false
	}
	p := u.automation.get()
	return p.Enabled && p.Mode == "autonomous" && !p.Paused && p.policyAuthorized() && p.allows(core.Incident{Host: strings.TrimPrefix(r.Target.ID, "node:"), Unit: r.Name}, time.Now()) == nil
}

type universalPlanner struct{ u *universalRuntime }

func (p universalPlanner) Plan(ctx context.Context, r universal.Resource, e universal.Evidence, a []string) (universal.Choice, error) {
	v := p.u.llm.get()
	refs := []universal.Reference{}
	// Reuse the verified namespace-filtered search API only with local embedding
	// inference. Cloud knowledge needs project/namespace ACLs before broad reuse.
	embedding, err := url.Parse(os.Getenv("INCIDENT_EMBEDDING_URL"))
	localEmbedding := false
	if err == nil {
		ip := net.ParseIP(embedding.Hostname())
		localEmbedding = embedding.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	}
	if p.u.knowledge != nil && localEmbedding && r.Target.Provider == "linux" {
		searchCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		results, searchErr := p.u.knowledge.Search(searchCtx, knowledge.Query{Query: r.Name + " service failed", Host: strings.TrimPrefix(r.Target.ID, "node:"), Unit: r.Name, Limit: 3})
		cancel()
		if searchErr == nil {
			for _, hit := range results.Hits {
				text := hit.Excerpt
				if len(text) > 1000 {
					text = text[:1000]
				}
				refs = append(refs, universal.Reference{ID: hit.ID, Text: text})
			}
		}
	}
	ctx, release, err := p.u.llm.acquire(ctx, "autopilot", false)
	if err != nil {
		return universal.Choice{}, err
	}
	defer release()
	p.u.llm.countAttempt("universal")
	return (universal.LocalPlanner{Endpoint: v.URL, Model: v.Model, APIKey: p.u.llm.key(), Knowledge: refs}).Plan(ctx, r, e, a)
}
func (u *universalRuntime) run(ctx context.Context) bool {
	u.mu.Lock()
	if u.job {
		u.mu.Unlock()
		return false
	}
	u.job = true
	runCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	u.cancel = cancel
	u.mu.Unlock()
	go func() {
		defer cancel()
		err := u.engine.Run(runCtx)
		ledger, _ := u.engine.Snapshot()
		u.mu.Lock()
		defer u.mu.Unlock()
		u.job = false
		u.cancel = nil
		u.lastError = ""
		if err != nil {
			u.lastError = "조사 주기 중단 · 활성화·연결·시간 제한을 확인하세요"
		}
		if persistErr := writeUniversal(u.path, universalDisk{u.policy, u.approvedBy, ledger}); persistErr != nil {
			u.lastError = "조사 기록 저장 실패 · 자동 실행 중지"
			u.policy.Enabled = false
		}
	}()
	return true
}
func (u *universalRuntime) start(ctx context.Context) {
	go func() {
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if u.get().Enabled {
					u.run(ctx)
				}
				timer.Reset(time.Duration(u.get().IntervalSeconds) * time.Second)
			}
		}
	}()
}
func registerUniversal(mux *http.ServeMux, u *universalRuntime, ctx context.Context) {
	mux.HandleFunc("POST /api/universal/stop", func(w http.ResponseWriter, r *http.Request) {
		a, _ := r.Context().Value(principalKey{}).(issuedToken)
		if a.Role != "admin" {
			http.Error(w, "administrator required", 403)
			return
		}
		err := u.engine.Checkpoint(func(ledger universal.Ledger) error {
			u.mu.Lock()
			defer u.mu.Unlock()
			u.policy.Enabled = false
			u.policy.AutoRepair = false
			if u.cancel != nil {
				u.cancel()
			}
			return writeUniversal(u.path, universalDisk{u.policy, u.approvedBy, ledger})
		})
		if err != nil {
			http.Error(w, "stop persistence failed; in-memory execution disabled", 500)
			return
		}
		respond(w, 200, map[string]string{"status": "stopped", "message": "중지되었습니다. 이미 원격에 전달된 작업의 취소는 실제 노드에서 확인하세요."})
	})
	mux.HandleFunc("GET /api/universal", func(w http.ResponseWriter, r *http.Request) {
		l, running := u.engine.Snapshot()
		targets := u.targets()
		for i := range targets {
			targets[i].Scope = ""
		}
		for i := range l.Records {
			l.Records[i].Resource.Target.Scope = ""
		}
		u.mu.Lock()
		actor, lastErr, job := u.approvedBy, u.lastError, u.job
		u.mu.Unlock()
		respond(w, 200, map[string]any{"policy": u.get(), "approved_by": actor, "targets": targets, "records": l.Records, "running": running || job, "last_error": lastErr, "execution_enabled": u.execution, "legacy_attempt_review_required": len(l.UnmappedAttempts) > 0, "unmapped_attempt_count": len(l.UnmappedAttempts), "providers": map[string]string{"linux": "systemd discovery, fixed status tools, policy-approved restart, two runtime verifications", "kubernetes": "read-only Node discovery; mutation provider not installed", "openstack": "read-only VM/hypervisor discovery; mutation provider not installed"}})
	})
	mux.HandleFunc("PUT /api/universal/policy", func(w http.ResponseWriter, r *http.Request) {
		a, _ := r.Context().Value(principalKey{}).(issuedToken)
		if a.Role != "admin" {
			http.Error(w, "administrator required", 403)
			return
		}
		var p universal.Policy
		if !decode(w, r, &p) {
			return
		}
		if err := p.Validate(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		targets := u.targets()
		for _, id := range p.Targets {
			found := false
			for _, t := range targets {
				if t.ID == id {
					found = true
				}
			}
			if !found {
				http.Error(w, "registered target required", 400)
				return
			}
		}
		// Snapshot the ledger before locking policy: the engine saves under its own lock.
		l, _ := u.engine.Snapshot()
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.job {
			if u.cancel != nil {
				u.cancel()
			}
			http.Error(w, "investigation cancellation requested; retry after completion", 409)
			return
		}
		if err := writeUniversal(u.path, universalDisk{p, a.ID, l}); err != nil {
			http.Error(w, "policy persistence failed", 500)
			return
		}
		u.policy = p
		u.approvedBy = a.ID
		respond(w, 200, map[string]string{"status": "applied", "message": "적용되었습니다."})
	})
	mux.HandleFunc("POST /api/universal/run", func(w http.ResponseWriter, r *http.Request) {
		a, _ := r.Context().Value(principalKey{}).(issuedToken)
		if a.Role != "admin" {
			http.Error(w, "administrator required", 403)
			return
		}
		if !u.get().Enabled {
			http.Error(w, "enable investigation policy first", 409)
			return
		}
		if !u.run(ctx) {
			http.Error(w, "investigation already running", 409)
			return
		}
		respond(w, 202, map[string]string{"status": "accepted"})
	})
}

type universalLinux struct{ u *universalRuntime }

func (p universalLinux) call(ctx context.Context, t universal.Target, operation, unit string, e universal.Evidence) ([]byte, error) {
	if !p.u.current(t) {
		return nil, errors.New("target changed")
	}
	host := strings.TrimPrefix(t.ID, "node:")
	address, cred, err := p.u.observer.target(core.ServiceProfile{Resource: core.ResourceRef{Host: host}})
	if err != nil {
		return nil, err
	}
	release, err := p.u.observer.store.AcquireNodeWork(ctx, host, address+":"+strconv.Itoa(cred.port()), "universal-"+operation)
	if err != nil {
		return nil, err
	}
	defer release()
	if !p.u.current(t) {
		return nil, errors.New("target changed after admission")
	}
	r := universal.Resource{Target: t, ID: unit, Name: unit, Kind: "systemd-service"}
	if operation == "restart" && (!p.u.permits(r) || !universalPolicyPermits(p.u.get(), r)) {
		return nil, errors.New("execution disabled")
	}
	input, _ := json.Marshal(map[string]any{"operation": operation, "unit": unit, "identity": e.Identity, "facts": e.Facts})
	command := "python3 -c " + quoteServiceArg(universalSystemdScript) + " " + quoteServiceArg(base64.StdEncoding.EncodeToString(input))
	if operation == "restart" && cred.User != "root" {
		command = "sudo -n -- " + command
	}
	remote := p.u.observer.remote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	bounded, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	data, err := remote(bounded, address, cred, command)
	if err != nil || len(data) > 128*1024 {
		return nil, errors.New("fixed SSH tool failed")
	}
	return data, nil
}
func universalPolicyPermits(p universal.Policy, r universal.Resource) bool {
	if !p.Enabled || !p.AutoRepair || !slices.Contains(p.Targets, r.Target.ID) {
		return false
	}
	for _, v := range p.RepairPatterns {
		if match, _ := filepath.Match(v, r.Name); match {
			return true
		}
	}
	return false
}

var universalUnit = regexp.MustCompile(`^[A-Za-z0-9_.@:-]{1,240}\.service$`)

func protectedUniversalUnit(unit string) bool {
	for _, v := range []string{"ssh", "network", "firewall", "kiki-incident", "systemd-", "dbus", "polkit", "audit", "getty"} {
		if strings.HasPrefix(unit, v) {
			return true
		}
	}
	return false
}
func (p universalLinux) Discover(ctx context.Context, t universal.Target) ([]universal.Resource, error) {
	data, err := p.call(ctx, t, "discover", "", universal.Evidence{})
	if err != nil {
		return nil, err
	}
	var names []string
	if json.Unmarshal(data, &names) != nil {
		return nil, errors.New("invalid discovery response")
	}
	out := []universal.Resource{}
	for _, name := range names {
		if universalUnit.MatchString(name) {
			out = append(out, universal.Resource{Target: t, ID: name, Name: name, Kind: "systemd-service"})
		}
	}
	return out, nil
}
func (p universalLinux) Inspect(ctx context.Context, r universal.Resource, tool string) (universal.Evidence, error) {
	if !universalUnit.MatchString(r.Name) || r.ID != r.Name {
		return universal.Evidence{}, errors.New("invalid unit")
	}
	data, err := p.call(ctx, r.Target, tool, r.Name, universal.Evidence{})
	if err != nil {
		return universal.Evidence{}, err
	}
	var v universal.Evidence
	if json.Unmarshal(data, &v) != nil {
		return v, errors.New("invalid tool response")
	}
	v.At = time.Now().UTC()
	if v.Facts["Result"] == "signal" && v.Facts["ExecMainCode"] == "2" {
		v.FailureMode = "process terminated by signal " + v.Facts["ExecMainStatus"] + "; root cause unconfirmed"
	}
	return universal.Seal(v), nil
}
func (p universalLinux) Actions(r universal.Resource) []string {
	if protectedUniversalUnit(r.Name) {
		return nil
	}
	return []string{"restart"}
}
func (p universalLinux) Permitted(r universal.Resource, e universal.Evidence, a string) bool {
	if strings.HasPrefix(r.Name, "systemd-coredump@") || a != "restart" || protectedUniversalUnit(r.Name) || e.Tool != "diagnostics" || e.DiagnosticsStatus != "complete" || e.State != "failed" || e.Facts["LoadState"] != "loaded" {
		return false
	}
	for _, signal := range []string{"permission_denied", "storage_exhausted", "memory_exhausted", "port_conflict", "configuration_error"} {
		if strings.Contains(e.Facts["DiagnosticSignals"], signal) {
			return false
		}
	}
	return true
}
func (p universalLinux) Execute(ctx context.Context, r universal.Resource, a string, e universal.Evidence) error {
	if !p.Permitted(r, e, a) {
		return errors.New("unsupported action")
	}
	_, err := p.call(ctx, r.Target, a, r.Name, e)
	return err
}

type universalCloud struct{ u *universalRuntime }

func (p universalCloud) nodes(ctx context.Context, t universal.Target) ([]cloudNode, error) {
	if !p.u.current(t) {
		return nil, errors.New("cluster changed")
	}
	p.u.clusters.mu.Lock()
	var c cloudCluster
	for _, v := range p.u.clusters.items {
		if "cluster:"+v.ID == t.ID {
			c = v
		}
	}
	p.u.clusters.mu.Unlock()
	if c.ID == "" {
		return nil, errors.New("cluster missing")
	}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return c.discover(bounded)
}
func (p universalCloud) Discover(ctx context.Context, t universal.Target) ([]universal.Resource, error) {
	nodes, err := p.nodes(ctx, t)
	if err != nil {
		return nil, err
	}
	out := []universal.Resource{}
	for _, n := range nodes {
		out = append(out, universal.Resource{Target: t, ID: n.ID, Name: n.Name, Kind: n.Kind})
	}
	return out, nil
}
func (p universalCloud) Inspect(ctx context.Context, r universal.Resource, _ string) (universal.Evidence, error) {
	nodes, err := p.nodes(ctx, r.Target)
	if err != nil {
		return universal.Evidence{}, err
	}
	for _, n := range nodes {
		if n.ID == r.ID && n.Name == r.Name {
			state := "unknown"
			switch n.Status {
			case "ready", "active", "up":
				state = "healthy"
			case "down", "notready", "not_ready", "error":
				state = "failed"
			}
			return universal.Seal(universal.Evidence{Identity: universalBinding([]string{r.Target.ID, n.ID}), At: time.Now().UTC(), State: state, Facts: map[string]string{"status": n.Status, "kind": n.Kind}}), nil
		}
	}
	return universal.Evidence{}, errors.New("resource missing")
}
func (universalCloud) Actions(universal.Resource) []string { return nil }
func (universalCloud) Execute(context.Context, universal.Resource, string, universal.Evidence) error {
	return errors.New("cloud mutation provider not installed")
}
