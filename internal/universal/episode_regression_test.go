package universal

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func regressionResource() Resource {
	return Resource{Target: Target{ID: "node:lab", Provider: "linux", Scope: "registered"}, ID: "lab.service", Name: "lab.service", Kind: "systemd-service"}
}
func TestUniversalCredentialRotationCannotResetAttempt(t *testing.T) {
	p := &testProvider{state: "failed"}
	e, _ := fixture(p)
	_ = e.Run(testContext(t))
	ledger, _ := e.Snapshot()
	p.executed = 0
	restored, _ := fixture(p)
	restored.Restore(ledger)
	restored.Targets = func() []Target { return []Target{{ID: "node:lab", Provider: "linux", Scope: "rotated-credential"}} }
	_ = restored.Run(testContext(t))
	v, _ := restored.Snapshot()
	if p.executed != 0 || len(v.Attempts) != 1 {
		t.Fatal("credential rotation reopened execution budget")
	}
	a, b := regressionResource(), regressionResource()
	b.Target.Scope = "other"
	if a.Key() != b.Key() {
		t.Fatal("binding is part of resource identity")
	}
}

type episodeProvider struct {
	*testProvider
	inspectError, discoverError, stale, unknown, empty bool
}

func (p *episodeProvider) Discover(ctx context.Context, t Target) ([]Resource, error) {
	if p.discoverError {
		return nil, errors.New("unreachable")
	}
	if p.empty {
		return nil, nil
	}
	return p.testProvider.Discover(ctx, t)
}
func (p *episodeProvider) Inspect(ctx context.Context, r Resource, tool string) (Evidence, error) {
	if p.inspectError {
		return Evidence{}, errors.New("collection failed")
	}
	v, err := p.testProvider.Inspect(ctx, r, tool)
	if p.stale {
		v.At = time.Now().Add(-time.Hour)
	}
	if p.unknown {
		v.State = "unknown"
	}
	return Seal(v), err
}
func TestUniversalCollectionFailureBreaksHealthyContinuity(t *testing.T) {
	for _, mode := range []string{"inspection", "discovery", "stale", "unknown", "time-gap"} {
		t.Run(mode, func(t *testing.T) {
			base := &testProvider{state: "healthy"}
			e, _ := fixture(base)
			p := &episodeProvider{testProvider: base}
			e.Providers["linux"] = p
			r := regressionResource()
			key := r.Key()
			old := time.Now().Add(-time.Hour)
			last := time.Now().Add(-30 * time.Second)
			if mode == "time-gap" {
				last = old
			}
			e.Restore(Ledger{SchemaVersion: 2, Attempts: map[string]time.Time{key: old}, TrackedResources: map[string]Resource{key: r}, HealthySince: map[string]time.Time{key: old}, HealthyLast: map[string]time.Time{key: last}, HealthySamples: map[string]int{key: 20}})
			p.inspectError = mode == "inspection"
			p.discoverError = mode == "discovery"
			p.stale = mode == "stale"
			p.unknown = mode == "unknown"
			_ = e.Run(testContext(t))
			p.inspectError = false
			p.discoverError = false
			p.stale = false
			p.unknown = false
			_ = e.Run(testContext(t))
			v, _ := e.Snapshot()
			if len(v.Attempts) != 1 || v.HealthySamples[key] > 2 {
				t.Fatal("unobserved interval accepted as healthy", v.HealthySamples[key])
			}
		})
	}
}
func TestUniversalHealthyWatchReopensOnlyAfterFullWindow(t *testing.T) {
	p := &testProvider{state: "healthy"}
	e, _ := fixture(p)
	r := regressionResource()
	key := r.Key()
	start := time.Now().Add(-10 * time.Minute)
	e.Restore(Ledger{SchemaVersion: 2, Attempts: map[string]time.Time{key: start}, TrackedResources: map[string]Resource{key: r}})
	for i := 0; i < 5; i++ {
		e.observeEpisode(r, Evidence{State: "healthy", At: start.Add(time.Duration(i) * time.Minute)})
	}
	v, _ := e.Snapshot()
	if len(v.Attempts) != 1 {
		t.Fatal("healthy window too short")
	}
	e.observeEpisode(r, Evidence{State: "healthy", At: start.Add(5 * time.Minute)})
	v, _ = e.Snapshot()
	if len(v.Attempts) != 0 || len(v.TrackedResources) != 0 {
		t.Fatal("completed episode not retired")
	}
}
func TestUniversalHistoryRetentionCannotLoseActiveTracking(t *testing.T) {
	p := &testProvider{state: "healthy"}
	e, _ := fixture(p)
	provider := &episodeProvider{testProvider: p, empty: true}
	e.Providers["linux"] = provider
	r := regressionResource()
	key := r.Key()
	e.Restore(Ledger{SchemaVersion: 2, Attempts: map[string]time.Time{key: time.Now()}, TrackedResources: map[string]Resource{key: r}})
	for i := 0; i < 250; i++ {
		e.append(Record{})
	}
	data, _ := json.Marshal(func() Ledger { v, _ := e.Snapshot(); return v }())
	var disk Ledger
	_ = json.Unmarshal(data, &disk)
	restored, _ := fixture(p)
	restored.Providers["linux"] = provider
	restored.Restore(disk)
	restored.Targets = func() []Target { return []Target{{ID: "node:lab", Provider: "linux", Scope: "rotated"}} }
	_ = restored.Run(testContext(t))
	v, _ := restored.Snapshot()
	if p.inspected != 1 || len(v.Attempts) != 1 || len(v.TrackedResources) != 1 || len(v.Records) != 200 {
		t.Fatalf("tracking lost across retention/restart: inspected=%d", p.inspected)
	}
}
func TestUniversalLegacyAttemptsMigrateWithoutReopeningBudget(t *testing.T) {
	p := &testProvider{state: "failed"}
	e, _ := fixture(p)
	r := regressionResource()
	old := time.Now().Add(-time.Hour)
	e.Restore(Ledger{Attempts: map[string]time.Time{r.legacyKey(): old}, Records: []Record{{Resource: r}}, HealthySince: map[string]time.Time{r.legacyKey(): old}, HealthySamples: map[string]int{r.legacyKey(): 5}})
	v, _ := e.Snapshot()
	if v.SchemaVersion != 2 || len(v.Attempts) != 1 || len(v.TrackedResources) != 1 || len(v.HealthySince) != 0 {
		t.Fatal("legacy migration invalid")
	}
	_ = e.Run(testContext(t))
	if p.executed != 0 {
		t.Fatal("migration reset attempt")
	}
}
func TestUniversalUnmappedLegacyAttemptBlocksAutomaticMutation(t *testing.T) {
	p := &testProvider{state: "failed"}
	e, _ := fixture(p)
	e.Restore(Ledger{Attempts: map[string]time.Time{"unrecoverable-old-hash": time.Now()}})
	_ = e.Run(testContext(t))
	v, _ := e.Snapshot()
	if p.executed != 0 || len(v.UnmappedAttempts) != 1 {
		t.Fatal("unknown legacy attempt silently discarded")
	}
}
