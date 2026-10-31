package service

import (
	"context"
	"errors"
	"sync"
	"time"

	"kiki-incident-ai/internal/core"
)

// Providers own runtime/identity semantics; the engine owns persisted policy,
// retry accounting, bounded scheduling and verification sequencing.
type RecoveryProvider interface {
	Acquire(context.Context, core.ServiceRecoveryView) (RecoverySession, error)
}
type RecoverySession interface {
	Check(context.Context) error
	CredentialBinding() string
	Observe(context.Context, string) (Observation, error)
	Execute(context.Context, core.ServiceRecoveryAttempt, Observation) error
	Recovered(core.ServiceRecoveryAttempt, Observation, Observation) bool
	Close()
}
type RecoveryEngine struct {
	Store     *core.Store
	Providers map[string]RecoveryProvider // immutable after start
	// Tests can shorten waits; production uses context-aware timers.
	Wait        func(context.Context, time.Duration) error
	MaxDuration time.Duration
	mu          sync.Mutex
	active      map[string]bool
	slots       chan struct{}
	cursor      int
	running     bool
	lastRun     time.Time
	lastError   string
}

func recoveryWait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type RecoveryReview struct {
	PlanID         string `json:"plan_id,omitempty"`
	ProfileVersion string `json:"profile_version"`
	ObservationID  string `json:"observation_id"`
	GrantID        string `json:"grant_id"`
}

func (e *RecoveryEngine) Recover(ctx context.Context, id string) (core.ServiceRecoveryAttempt, error) {
	return e.recover(ctx, id, nil)
}

func (e *RecoveryEngine) RecoverReviewed(ctx context.Context, id string, review RecoveryReview) (core.ServiceRecoveryAttempt, error) {
	return e.recover(ctx, id, &review)
}

func (e *RecoveryEngine) recover(ctx context.Context, id string, review *RecoveryReview) (result core.ServiceRecoveryAttempt, err error) {
	if err = ctx.Err(); err != nil {
		return result, err
	}
	view := e.Store.ServiceRecoveryView(id)
	if view.Profile.Goal != nil && (review == nil || review.PlanID == "" || review.PlanID != view.Grant.PlanID) {
		return result, errors.New("goal recovery requires explicit review of the approved plan")
	}
	if review != nil && (review.ProfileVersion == "" || review.ObservationID == "" || review.GrantID == "" || review.ProfileVersion != view.Profile.Version || review.ObservationID != view.Observation.ID || review.GrantID != view.Grant.ID) {
		return result, errors.New("reviewed profile, observation or approval changed")
	}
	action, err := core.EvaluateServiceRecovery(view, time.Now().UTC())
	if err != nil {
		return result, err
	}
	provider := e.Providers[view.Profile.Resource.Kind]
	if provider == nil {
		return result, errors.New("recovery provider unavailable")
	}
	e.mu.Lock()
	if e.active == nil {
		e.active = map[string]bool{}
	}
	if e.slots == nil {
		e.slots = make(chan struct{}, 2)
	}
	key := view.Profile.Resource.Key()
	if e.active[key] {
		e.mu.Unlock()
		return result, errors.New("resource recovery already running")
	}
	select {
	case e.slots <- struct{}{}:
	default:
		e.mu.Unlock()
		return result, errors.New("recovery worker capacity reached")
	}
	e.active[key] = true
	e.mu.Unlock()
	defer func() { e.mu.Lock(); delete(e.active, key); <-e.slots; e.mu.Unlock() }()
	timeout := time.Duration(view.Profile.Recovery.VerifyTimeoutSeconds)*time.Second + 45*time.Second
	if e.MaxDuration > 0 && e.MaxDuration < timeout {
		timeout = e.MaxDuration
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	session, err := provider.Acquire(ctx, view)
	if err != nil {
		return result, err
	}
	defer session.Close()
	if err = session.Check(ctx); err != nil {
		return result, err
	}
	before, err := session.Observe(ctx, "preflight")
	if err != nil {
		return result, err
	}
	if core.RecoveryFailureAction(before) != action || before.RecoveryIdentity() != view.Grant.InstanceID || before.UID == nil || *before.UID != view.Grant.UID {
		return result, errors.New("live failure or execution identity changed")
	}
	if err = session.Check(ctx); err != nil {
		return result, err
	}
	result, err = e.Store.ReserveServiceRecovery(id, view.Profile.Version, before.ID, view.Grant.ID, session.CredentialBinding())
	if err != nil {
		return result, err
	}
	finished := false
	defer func() {
		if !finished {
			a, finishErr := e.Store.FinishServiceRecovery(result.ID, "interrupted", "recovery interrupted; observe before retry", nil)
			if finishErr == nil {
				result = a
			} else {
				err = errors.Join(err, finishErr)
			}
		}
	}()
	finish := func(state, reason string, ids []string) (core.ServiceRecoveryAttempt, error) {
		a, finishErr := e.Store.FinishServiceRecovery(result.ID, state, reason, ids)
		if finishErr == nil {
			finished = true
			result = a
		} else {
			return result, finishErr
		}
		return a, finishErr
	}
	if err = session.Check(ctx); err != nil {
		return result, err
	}
	if err = e.Store.AuthorizeServiceRecoveryExecution(result.ID, session.CredentialBinding()); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if err = session.Execute(ctx, result, before); err != nil {
		a, finishErr := finish("failed", "execution failed or outcome is unknown; no success inferred from SSH", nil)
		return a, errors.Join(err, finishErr)
	}
	if err = e.Store.MarkServiceRecoveryVerifying(result.ID); err != nil {
		return result, err
	}
	verifyCtx, stopVerify := context.WithTimeout(ctx, time.Duration(view.Profile.Recovery.VerifyTimeoutSeconds)*time.Second)
	defer stopVerify()
	wait := e.Wait
	if wait == nil {
		wait = recoveryWait
	}
	interval := time.Duration(view.Profile.Recovery.VerifyIntervalSeconds) * time.Second
	passed := []string{}
	for {
		if err = session.Check(verifyCtx); err != nil {
			return result, err
		}
		after, observeErr := session.Observe(verifyCtx, "verification")
		if observeErr == nil && core.ServiceGoalSatisfied(view.Profile, after) && session.Recovered(result, before, after) {
			passed = append(passed, after.ID)
		} else {
			passed = nil
		}
		if len(passed) == 2 {
			if err = session.Check(verifyCtx); err != nil {
				return result, err
			}
			return finish("verified", "two successive runtime and functional checks passed", passed)
		}
		if err = wait(verifyCtx, interval); err != nil {
			a, finishErr := finish("failed", "post-recovery verification did not confirm stable functional health", nil)
			return a, errors.Join(err, finishErr)
		}
	}
}

func (e *RecoveryEngine) RunOnce(ctx context.Context) {
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return
	}
	e.running = true
	e.lastError = ""
	e.mu.Unlock()
	defer func() { e.mu.Lock(); e.running = false; e.lastRun = time.Now().UTC(); e.mu.Unlock() }()
	profiles := []core.ServiceProfile{}
	for _, p := range e.Store.ServiceProfiles() {
		if p.Mode == "autonomous" && p.Recovery.Enabled && p.ObservationEnabled && p.Goal == nil {
			profiles = append(profiles, p)
		}
	}
	if len(profiles) == 0 {
		return
	}
	e.mu.Lock()
	start := e.cursor % len(profiles)
	n := len(profiles)
	if n > 8 {
		n = 8
	}
	e.cursor = (start + n) % len(profiles)
	e.mu.Unlock()
	jobs := make(chan string, n)
	for i := 0; i < n; i++ {
		jobs <- profiles[(start+i)%len(profiles)].ID
	}
	close(jobs)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctx.Err() != nil {
					return
				}
				v := e.Store.ServiceRecoveryView(id)
				if _, err := core.EvaluateServiceRecovery(v, time.Now().UTC()); err != nil {
					continue
				}
				if _, err := e.Recover(ctx, id); err != nil {
					e.mu.Lock()
					e.lastError = "service recovery held or failed; inspect profile recovery history"
					e.mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
}
func (e *RecoveryEngine) Start(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		e.RunOnce(ctx)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				e.RunOnce(ctx)
			}
		}
	}()
}
func (e *RecoveryEngine) Status() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	return map[string]any{"running": e.running, "active": len(e.active), "workers": 2, "batch_limit": 8, "last_run": e.lastRun, "last_error": e.lastError}
}
