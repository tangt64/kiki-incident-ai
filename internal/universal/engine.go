// Package universal coordinates bounded discovery, local-model investigation and
// provider-owned recovery. Model output never contains executable commands.
package universal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"sync"
	"time"
)

type Target struct {
	ID       string `json:"id"`
	Provider string `json:"provider"`
	Scope    string `json:"scope"`
}
type Resource struct {
	Target Target `json:"target"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
}

func (r Resource) Key() string {
	// Resource identity survives credential/address binding changes. The provider
	// still checks the current binding separately immediately before execution.
	r.Target.Scope = ""
	r.Name = ""
	return r.legacyKey()
}
func (r Resource) legacyKey() string {
	b, _ := json.Marshal(r)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type Evidence struct {
	Tool              string            `json:"tool"`
	FailureMode       string            `json:"failure_mode,omitempty"`
	DiagnosticsStatus string            `json:"diagnostics_status,omitempty"`
	ID                string            `json:"id"`
	Identity          string            `json:"identity"`
	State             string            `json:"state"`
	Facts             map[string]string `json:"facts"`
	At                time.Time         `json:"at"`
}

func Seal(e Evidence) Evidence {
	e.ID = ""
	b, _ := json.Marshal(e)
	h := sha256.Sum256(b)
	e.ID = hex.EncodeToString(h[:])
	return e
}

type Choice struct {
	EvidenceID string `json:"evidence_id"`
	Action     string `json:"action"`
	Reason     string `json:"reason"`
}
type Planner interface {
	Plan(context.Context, Resource, Evidence, []string) (Choice, error)
}
type Provider interface {
	Discover(context.Context, Target) ([]Resource, error)
	Inspect(context.Context, Resource, string) (Evidence, error)
	Actions(Resource) []string
	Execute(context.Context, Resource, string, Evidence) error
}

// Providers may impose extra evidence requirements beyond the global policy.
type EvidenceGate interface {
	Permitted(Resource, Evidence, string) bool
}
type Policy struct {
	Enabled    bool     `json:"enabled"`
	AutoRepair bool     `json:"auto_repair"`
	Targets    []string `json:"targets"`
	// Explicit resource-name patterns are approved once, independently of incidents.
	RepairPatterns  []string `json:"repair_patterns"`
	IntervalSeconds int      `json:"interval_seconds"`
	CooldownSeconds int      `json:"cooldown_seconds"`
}

func (p Policy) Validate() error {
	if p.IntervalSeconds < 30 || p.IntervalSeconds > 86400 || p.CooldownSeconds < 60 || p.CooldownSeconds > 86400 {
		return errors.New("interval/cooldown outside supported range")
	}
	if len(p.Targets) > 10000 || len(p.RepairPatterns) > 64 {
		return errors.New("policy scope too large")
	}
	for _, v := range p.RepairPatterns {
		if v == "" || len(v) > 255 {
			return errors.New("invalid repair pattern")
		}
		if _, err := path.Match(v, "probe"); err != nil {
			return err
		}
	}
	if p.AutoRepair && (len(p.Targets) == 0 || len(p.RepairPatterns) == 0) {
		return errors.New("automatic repair requires explicit targets and resource patterns")
	}
	return nil
}

type Record struct {
	Resource  Resource   `json:"resource"`
	State     string     `json:"state"`
	Reason    string     `json:"reason"`
	Evidence  []Evidence `json:"evidence"`
	Choices   []Choice   `json:"choices"`
	Started   time.Time  `json:"started"`
	Completed time.Time  `json:"completed"`
}
type Ledger struct {
	SchemaVersion    int                  `json:"schema_version"`
	TrackedResources map[string]Resource  `json:"tracked_resources,omitempty"`
	UnmappedAttempts map[string]time.Time `json:"unmapped_attempts,omitempty"`
	NextTarget       int                  `json:"next_target"`
	ResourceCursor   map[string]int       `json:"resource_cursor,omitempty"`
	Attempts         map[string]time.Time `json:"attempts"`
	HealthySince     map[string]time.Time `json:"healthy_since,omitempty"`
	HealthySamples   map[string]int       `json:"healthy_samples,omitempty"`
	HealthyLast      map[string]time.Time `json:"healthy_last,omitempty"`
	Records          []Record             `json:"records"`
}
type Engine struct {
	Providers        map[string]Provider
	Targets          func() []Target
	Planner          Planner
	Policy           func() Policy
	ExecutionAllowed func(Resource) bool
	Save             func(Ledger) error
	OnRecord         func(Record)
	Wait             func(context.Context, time.Duration) error
	mu               sync.Mutex
	running          bool
	ledger           Ledger
}

func (e *Engine) Restore(v Ledger) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if v.SchemaVersion < 2 {
		// Old history may have already lost attempted resources. Preserve opaque
		// reservations and block new writes rather than silently resetting them.
		known := map[string]Resource{}
		for _, r := range v.Records {
			if r.Resource.ID != "" {
				known[r.Resource.legacyKey()] = r.Resource
			}
		}
		attempts := map[string]time.Time{}
		tracked := map[string]Resource{}
		unmapped := map[string]time.Time{}
		for key, at := range v.Attempts {
			if r, ok := known[key]; ok {
				stable := r.Key()
				if at.After(attempts[stable]) {
					attempts[stable] = at
				}
				tracked[stable] = r
			} else {
				unmapped[key] = at
			}
		}
		v.Attempts = attempts
		v.TrackedResources = tracked
		v.UnmappedAttempts = unmapped
		// Legacy samples lack a last-observation timestamp: continuity is unproven.
		v.HealthySince = nil
		v.HealthySamples = nil
		v.HealthyLast = nil
	}
	// A v2 attempt must have independently retained resource metadata. Never
	// discard an inconsistent reservation and thereby reopen automatic execution.
	for key, at := range v.Attempts {
		r, ok := v.TrackedResources[key]
		if !ok || r.ID == "" || r.Key() != key {
			if v.UnmappedAttempts == nil {
				v.UnmappedAttempts = map[string]time.Time{}
			}
			v.UnmappedAttempts[key] = at
			delete(v.Attempts, key)
			delete(v.TrackedResources, key)
		}
	}
	v.SchemaVersion = 2
	e.ledger = v
}
func (e *Engine) Snapshot() (Ledger, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, _ := json.Marshal(e.ledger)
	var v Ledger
	_ = json.Unmarshal(b, &v)
	return v, e.running
}

// Checkpoint serializes policy writes with attempt reservations. The runtime
// callback follows the same engine -> runtime lock order as ordinary saves.
func (e *Engine) Checkpoint(write func(Ledger) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return write(e.ledger)
}
func (e *Engine) persist() error {
	e.ledger.SchemaVersion = 2
	if e.Save != nil {
		return e.Save(e.ledger)
	}
	return nil
}
func (e *Engine) append(r Record) {
	e.mu.Lock()
	e.ledger.Records = append(e.ledger.Records, r)
	if len(e.ledger.Records) > 200 {
		e.ledger.Records = e.ledger.Records[len(e.ledger.Records)-200:]
	}
	err := e.persist()
	e.mu.Unlock()
	if err == nil && e.OnRecord != nil {
		e.OnRecord(r)
	}
}
func (e *Engine) reserve(r Resource) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := r.Key()
	if len(e.ledger.UnmappedAttempts) > 0 {
		return errors.New("legacy attempt identity unresolved; administrator review required")
	}
	if e.ledger.Attempts == nil {
		e.ledger.Attempts = map[string]time.Time{}
	}
	if t := e.ledger.Attempts[key]; !t.IsZero() {
		return errors.New("attempt already consumed; administrator review required")
	}
	if len(e.ledger.Attempts) >= 10000 {
		return errors.New("attempt ledger capacity reached")
	}
	e.ledger.Attempts[key] = time.Now().UTC()
	if e.ledger.TrackedResources == nil {
		e.ledger.TrackedResources = map[string]Resource{}
	}
	e.ledger.TrackedResources[key] = r
	if err := e.persist(); err != nil {
		delete(e.ledger.Attempts, key)
		delete(e.ledger.TrackedResources, key)
		return err
	}
	return nil
}

func (e *Engine) breakContinuity(r Resource) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.clearHealthy(r.Key())
	_ = e.persist()
}
func (e *Engine) clearHealthy(key string) {
	delete(e.ledger.HealthySince, key)
	delete(e.ledger.HealthySamples, key)
	delete(e.ledger.HealthyLast, key)
}
func (e *Engine) breakTargetContinuity(t Target) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for key, r := range e.ledger.TrackedResources {
		if r.Target.ID == t.ID && r.Target.Provider == t.Provider {
			e.clearHealthy(key)
		}
	}
	_ = e.persist()
}

// Only independent subsequent watch observations can reopen a failure episode.
// Immediate post-command verification never resets the execution budget.
func (e *Engine) observeEpisode(r Resource, v Evidence) {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := r.Key()
	if e.ledger.HealthySince == nil {
		e.ledger.HealthySince = map[string]time.Time{}
	}
	if e.ledger.HealthySamples == nil {
		e.ledger.HealthySamples = map[string]int{}
	}
	if e.ledger.HealthyLast == nil {
		e.ledger.HealthyLast = map[string]time.Time{}
	}
	if v.State != "healthy" {
		e.clearHealthy(key)
		_ = e.persist()
		return
	}
	attempt, ok := e.ledger.Attempts[key]
	if !ok {
		return
	}
	now := v.At
	last := e.ledger.HealthyLast[key]
	maxGap := time.Duration(2*e.Policy().IntervalSeconds)*time.Second + 10*time.Second
	since, exists := e.ledger.HealthySince[key]
	if !exists || last.IsZero() || !now.After(last) || now.Sub(last) > maxGap {
		since = now
		e.ledger.HealthySince[key] = now
		e.ledger.HealthySamples[key] = 0
	}
	e.ledger.HealthySamples[key]++
	e.ledger.HealthyLast[key] = now
	cooldown := time.Duration(e.Policy().CooldownSeconds) * time.Second
	if e.ledger.HealthySamples[key] >= 2 && now.Sub(since) >= cooldown && now.Sub(attempt) >= cooldown {
		delete(e.ledger.Attempts, key)
		delete(e.ledger.TrackedResources, key)
		e.clearHealthy(key)
	}
	_ = e.persist()
}
func fresh(v Evidence) bool {
	age := time.Since(v.At)
	return v.ID != "" && v.Identity != "" && age >= -5*time.Second && age < 2*time.Minute
}
func permits(p Policy, r Resource) bool {
	if !p.Enabled || !p.AutoRepair || !slices.Contains(p.Targets, r.Target.ID) {
		return false
	}
	for _, pattern := range p.RepairPatterns {
		if ok, _ := path.Match(pattern, r.Name); ok {
			return true
		}
	}
	return false
}
func (e *Engine) allowed(r Resource) bool {
	return permits(e.Policy(), r) && e.ExecutionAllowed != nil && e.ExecutionAllowed(r)
}
func (e *Engine) Run(ctx context.Context) error {
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return errors.New("investigation already running")
	}
	e.running = true
	e.mu.Unlock()
	defer func() { e.mu.Lock(); e.running = false; e.mu.Unlock() }()
	p := e.Policy()
	if !p.Enabled {
		return errors.New("universal investigation disabled")
	}
	targets := e.Targets()
	snapshot, _ := e.Snapshot()
	start := snapshot.NextTarget
	for index := 0; index < len(targets); index++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		targetIndex := (start + index) % len(targets)
		target := targets[targetIndex]
		e.mu.Lock()
		e.ledger.NextTarget = (targetIndex + 1) % len(targets)
		e.mu.Unlock()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !e.Policy().Enabled {
			return errors.New("investigation stopped")
		}
		if len(p.Targets) > 0 && !slices.Contains(p.Targets, target.ID) {
			continue
		}
		provider := e.Providers[target.Provider]
		if provider == nil {
			e.breakTargetContinuity(target)
			e.append(Record{Resource: Resource{Target: target}, State: "unsupported", Reason: "provider unavailable", Completed: time.Now().UTC()})
			continue
		}
		resources, err := provider.Discover(ctx, target)
		if err != nil {
			e.breakTargetContinuity(target)
			e.append(Record{Resource: Resource{Target: target}, State: "discovery_failed", Reason: "provider discovery failed", Completed: time.Now().UTC()})
			continue
		}
		if len(resources) > 512 {
			e.breakTargetContinuity(target)
			e.append(Record{Resource: Resource{Target: target}, State: "limited", Reason: "discovery exceeded 512 resources; no partial repair", Completed: time.Now().UTC()})
			continue
		}
		// Continue observing previously attempted resources even after they disappear
		// from the provider's failed-only discovery list.
		previous, _ := e.Snapshot()
		seen := map[string]bool{}
		for _, r := range resources {
			seen[r.Key()] = true
		}
		for key, r := range previous.TrackedResources {
			if r.Target.ID == target.ID && r.Target.Provider == target.Provider && !seen[key] && !previous.Attempts[key].IsZero() {
				// A credential rotation requires fresh observation with the new binding,
				// while the stable resource keeps its previous attempt budget.
				r.Target = target
				resources = append(resources, r)
				seen[r.Key()] = true
			}
		}
		sort.Slice(resources, func(i, j int) bool { return resources[i].Key() < resources[j].Key() })
		resourceStart := previous.ResourceCursor[target.ID]
		for index := 0; index < len(resources); index++ {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			resourceIndex := (resourceStart + index) % len(resources)
			r := resources[resourceIndex]
			e.mu.Lock()
			if e.ledger.ResourceCursor == nil {
				e.ledger.ResourceCursor = map[string]int{}
			}
			e.ledger.ResourceCursor[target.ID] = (resourceIndex + 1) % len(resources)
			e.mu.Unlock()
			if r.Target != target || r.ID == "" || r.Name == "" {
				continue
			}
			e.append(e.investigate(ctx, provider, r))
		}
	}
	return nil
}
func (e *Engine) investigate(ctx context.Context, p Provider, r Resource) (record Record) {
	record = Record{Resource: r, State: "held", Started: time.Now().UTC(), Evidence: []Evidence{}, Choices: []Choice{}}
	defer func() { record.Completed = time.Now().UTC() }()
	evidence, err := p.Inspect(ctx, r, "status")
	if err != nil || !fresh(evidence) {
		e.breakContinuity(r)
		record.Reason = "fresh provider evidence unavailable"
		return
	}
	evidence.Tool = "status"
	evidence = Seal(evidence)
	record.Evidence = append(record.Evidence, evidence)
	e.observeEpisode(r, evidence)
	// One optional diagnostic tool, then one bounded action. A used tool is removed.
	for step := 0; step < 3; step++ {
		if !e.Policy().Enabled {
			record.Reason = "policy disabled"
			return
		}
		actions := []string{"hold"}
		if evidence.Tool != "diagnostics" && step < 2 {
			actions = append(actions, "inspect")
		}
		if evidence.State == "healthy" {
			actions = append(actions, "satisfied")
		}
		if evidence.State == "failed" && e.allowed(r) {
			for _, action := range p.Actions(r) {
				if gate, ok := p.(EvidenceGate); !ok || gate.Permitted(r, evidence, action) {
					actions = append(actions, action)
				}
			}
		}
		if e.Planner == nil {
			record.Reason = "local model unavailable"
			return
		}
		choice, err := e.Planner.Plan(ctx, r, evidence, actions)
		if err != nil {
			record.Reason = "local model failed; collection retained"
			return
		}
		if choice.EvidenceID != evidence.ID || !slices.Contains(actions, choice.Action) || len(choice.Reason) > 512 || !fresh(evidence) {
			record.Reason = "model proposal rejected"
			return
		}
		record.Choices = append(record.Choices, choice)
		switch choice.Action {
		case "hold":
			record.Reason = "model requested further review"
			return
		case "satisfied":
			record.State = "observed_healthy"
			record.Reason = "current observation healthy; no repair executed"
			return
		case "inspect":
			if step == 2 {
				record.Reason = "investigation step budget exhausted"
				return
			}
			next, err := p.Inspect(ctx, r, "diagnostics")
			if err != nil || !fresh(next) || next.Identity != evidence.Identity {
				record.Reason = "diagnostic evidence unavailable or target changed"
				return
			}
			next.Tool = "diagnostics"
			next = Seal(next)
			evidence = next
			record.Evidence = append(record.Evidence, evidence)
			if evidence.DiagnosticsStatus != "" && evidence.DiagnosticsStatus != "complete" {
				record.Reason = "diagnostic collection incomplete; recovery blocked"
				return
			}
		default:
			if !e.allowed(r) || evidence.State != "failed" {
				record.Reason = "execution policy blocked"
				return
			}
			// Persist one-shot accounting before any side effect. A timeout is not retried.
			if err := e.reserve(r); err != nil {
				record.Reason = err.Error()
				return
			}
			if !e.allowed(r) || ctx.Err() != nil {
				record.Reason = "execution cancelled"
				return
			}
			if err := p.Execute(ctx, r, choice.Action, evidence); err != nil {
				record.State = "execution_failed"
				record.Reason = "provider execution failed or outcome unknown; no automatic retry"
				return
			}
			for sample := 0; sample < 2; sample++ {
				if !e.allowed(r) {
					record.State = "verification_pending"
					record.Reason = "policy changed after execution"
					return
				}
				wait := e.Wait
				if wait == nil {
					wait = func(ctx context.Context, d time.Duration) error {
						timer := time.NewTimer(d)
						defer timer.Stop()
						select {
						case <-ctx.Done():
							return ctx.Err()
						case <-timer.C:
							return nil
						}
					}
				}
				if err := wait(ctx, time.Second); err != nil {
					record.State = "verification_pending"
					record.Reason = "verification interrupted"
					return
				}
				check, err := p.Inspect(ctx, r, "verification")
				record.Evidence = append(record.Evidence, check)
				if err != nil || !fresh(check) || check.Identity != evidence.Identity || check.State != "healthy" {
					record.State = "verification_failed"
					record.Reason = "consecutive healthy checks not satisfied"
					return
				}
			}
			record.State = "recovered"
			record.Reason = fmt.Sprintf("%s executed; two fresh provider checks passed", choice.Action)
			return
		}
	}
	return
}
