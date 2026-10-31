package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func occupyObservation(t *testing.T, f *recoveryFixture, capacity bool) func() {
	t.Helper()
	o := f.o
	o.mu.Lock()
	if capacity {
		o.slots <- struct{}{}
		o.slots <- struct{}{}
	} else {
		o.active[f.p.Resource.Key()] = true
	}
	o.mu.Unlock()
	return func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		if capacity {
			<-o.slots
			<-o.slots
		} else {
			delete(o.active, f.p.Resource.Key())
		}
	}
}

func TestRecoveryWaitsForObservationContentionWithoutSpendingBudget(t *testing.T) {
	for _, target := range []struct{ owner, mode, user string }{{"alice", "rootless", "alice"}, {"root", "rootful", "operator"}} {
		for _, capacity := range []bool{false, true} {
			t.Run(target.user+map[bool]string{true: "capacity", false: "resource"}[capacity], func(t *testing.T) {
				f := newRecoveryFixture(t, target.owner, target.mode, target.user)
				release := occupyObservation(t, f, capacity)
				type outcome struct {
					attempt core.ServiceRecoveryAttempt
					err     error
				}
				done := make(chan outcome, 1)
				go func() { a, e := f.runtime.engine.Recover(context.Background(), f.p.ID); done <- outcome{a, e} }()
				select {
				case result := <-done:
					release()
					t.Fatalf("recovery abandoned a transient observation conflict: %v", result.err)
				case <-time.After(100 * time.Millisecond):
				}
				if f.o.store.ServiceRecoveryView(f.p.ID).Budget.Attempts != 0 {
					release()
					t.Fatal("waiting spent recovery budget")
				}
				release()
				select {
				case result := <-done:
					if result.err != nil || result.attempt.State != "verified" || len(result.attempt.VerificationIDs) != 2 || f.executed.Load() != 1 {
						t.Fatal(result)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("recovery did not resume")
				}
				if len(f.o.store.NodeWorkStatus()) != 0 {
					t.Fatal("node work gate leaked")
				}
			})
		}
	}
}

func TestRecoveryObservationWaitRespectsCancellationAndRevocation(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "revoke"}[revoke], func(t *testing.T) {
			f := newRecoveryFixture(t, "alice", "rootless", "alice")
			release := occupyObservation(t, f, false)
			defer release()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := f.runtime.engine.Recover(ctx, f.p.ID); done <- err }()
			select {
			case e := <-done:
				t.Fatalf("did not wait: %v", e)
			case <-time.After(100 * time.Millisecond):
			}
			if revoke {
				if err := f.o.store.RevokeServiceRecovery(f.p.ID, "test"); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			select {
			case err := <-done:
				if err == nil || !revoke && !errors.Is(err, context.Canceled) || revoke && !strings.Contains(err.Error(), "approval") {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("waiting ignored cancellation/approval revocation")
			}
			if f.executed.Load() != 0 || f.o.store.ServiceRecoveryView(f.p.ID).Budget.Attempts != 0 || len(f.o.store.NodeWorkStatus()) != 0 {
				t.Fatal("aborted wait executed, consumed budget or leaked gate")
			}
		})
	}
}
