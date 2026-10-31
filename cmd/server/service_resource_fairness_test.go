package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestResourceRoundRobinSpendsOneTurnBeforeReturningToHotResource(t *testing.T) {
	o := &serviceObserver{}
	one, _ := o.acquireObservation(context.Background(), "held-one", false, nil)
	defer one()
	two, _ := o.acquireObservation(context.Background(), "held-two", false, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	keys := []string{"a", "a", "b", "b", "nfs"}
	channels := make([]<-chan admissionAnswer, 0, len(keys))
	for i, key := range keys {
		channels = append(channels, enqueueObservation(o, ctx, key))
		awaitObservationWaiters(t, o, i+1)
	}
	two()
	for _, index := range []int{0, 2, 4, 1, 3} {
		r := admissionResult(t, channels[index])
		if r.err != nil {
			t.Fatal(index, r.err)
		}
		r.release()
	}
	awaitObservationWaiters(t, o, 0)
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.resourceOrder) != 0 {
		t.Fatal("empty queue retained resource turns", o.resourceOrder)
	}
}

func TestResourceQuotaRejectsHotKeyAndAdmitsIndependentResources(t *testing.T) {
	o := &serviceObserver{}
	one, _ := o.acquireObservation(context.Background(), "held-one", false, nil)
	defer one()
	two, _ := o.acquireObservation(context.Background(), "held-two", false, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := enqueueObservation(o, ctx, "alice")
	awaitObservationWaiters(t, o, 1)
	b := enqueueObservation(o, ctx, "alice")
	awaitObservationWaiters(t, o, 2)
	if release, err := o.acquireObservation(ctx, "alice", true, nil); !errors.Is(err, errServiceResourceQueueFull) {
		if release != nil {
			release()
		}
		t.Fatal(err)
	}
	nfs := enqueueObservation(o, ctx, "nfs-mount")
	awaitObservationWaiters(t, o, 3)
	two()
	first := admissionResult(t, a)
	if first.err != nil {
		t.Fatal(first.err)
	}
	first.release()
	n := admissionResult(t, nfs)
	if n.err != nil {
		t.Fatal(n.err)
	}
	n.release()
	last := admissionResult(t, b)
	if last.err != nil {
		t.Fatal(last.err)
	}
	last.release()
	state := o.status()
	if state["resource_rejections"] != uint64(1) || state["queue_rejections"] != uint64(0) {
		t.Fatal(state)
	}
}

func TestResourceCancellationRemovesRingAndReturnsQuota(t *testing.T) {
	o := &serviceObserver{}
	one, _ := o.acquireObservation(context.Background(), "held-one", false, nil)
	defer one()
	two, _ := o.acquireObservation(context.Background(), "held-two", false, nil)
	defer two()
	ctx, cancel := context.WithCancel(context.Background())
	a := enqueueObservation(o, ctx, "hot")
	awaitObservationWaiters(t, o, 1)
	b := enqueueObservation(o, ctx, "hot")
	awaitObservationWaiters(t, o, 2)
	cancel()
	for _, c := range []<-chan admissionAnswer{a, b} {
		if r := admissionResult(t, c); !errors.Is(r.err, context.Canceled) {
			t.Fatal(r.err)
		}
	}
	awaitObservationWaiters(t, o, 0)
	o.mu.Lock()
	ring := append([]string(nil), o.resourceOrder...)
	o.mu.Unlock()
	if len(ring) != 0 {
		t.Fatal("cancelled key retained turn", ring)
	}
	nextCtx, stop := context.WithCancel(context.Background())
	defer stop()
	next := enqueueObservation(o, nextCtx, "hot")
	awaitObservationWaiters(t, o, 1)
	stop()
	if r := admissionResult(t, next); !errors.Is(r.err, context.Canceled) {
		t.Fatal(r.err)
	}
}

func TestResourceQuotaHTTPAliasesAndDryRunDoNotMutateLedger(t *testing.T) {
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	alias := f.p
	alias.ID = "alias"
	alias.Mode = "observe"
	alias.Recovery.Enabled = false
	alias.Recovery.AllowedActions = nil
	alias.Admission.MaxWaiting = 4
	alias, err := f.o.store.SaveServiceProfile(alias)
	if err != nil {
		t.Fatal(err)
	}
	before := f.o.store.ServiceRecoveryView(f.p.ID)
	one, _ := f.o.acquireObservation(context.Background(), "held-one", false, nil)
	defer one()
	two, _ := f.o.acquireObservation(context.Background(), "held-two", false, nil)
	defer two()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := enqueueObservation(f.o, ctx, f.p.Resource.Key())
	awaitObservationWaiters(t, f.o, 1)
	b := enqueueObservation(f.o, ctx, alias.Resource.Key())
	awaitObservationWaiters(t, f.o, 2)
	mux := http.NewServeMux()
	registerServiceRecovery(mux, f.runtime)
	registerServiceProfiles(mux, f.o.store, testAnalysisQueue(t, f.o.store), f.o)
	for _, suffix := range []string{"/inspect", "/recovery/dry-run"} {
		req := httptest.NewRequest("POST", "/api/service-profiles/"+alias.ID+suffix, strings.NewReader(`{"profile_version":"`+alias.Version+`"}`))
		req = req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{Role: "operator"}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != 429 || w.Header().Get("Retry-After") != "1" || w.Header().Get("X-Service-Admission-Rejection") != "resource_queue_full" {
			t.Fatal(w.Code, w.Body.String(), w.Header())
		}
	}
	if !reflect.DeepEqual(before, f.o.store.ServiceRecoveryView(f.p.ID)) || f.executed.Load() != 0 {
		t.Fatal("rejection changed ledger or recovered")
	}
	if f.o.store.ServiceResourceWaitingLimit(alias.Resource.Key()) != core.DefaultServiceResourceWaiting {
		t.Fatal("alias multiplied capacity")
	}
	cancel()
	admissionResult(t, a)
	admissionResult(t, b)
	awaitObservationWaiters(t, f.o, 0)
}

func TestQueuedPolicyEditReturnsQuotaWithoutReleasingOccupiedSlots(t *testing.T) {
	for _, remove := range []bool{false, true} {
		t.Run(fmt.Sprint(remove), func(t *testing.T) {
			o, p := newPodmanTestObserver(t)
			one, _ := o.acquireObservation(context.Background(), "held-one", false, nil)
			defer one()
			two, _ := o.acquireObservation(context.Background(), "held-two", false, nil)
			defer two()
			done := make(chan error, 1)
			go func() { _, err := o.inspectInteractive(context.Background(), p.ID); done <- err }()
			awaitObservationWaiters(t, o, 1)
			if remove {
				if err := o.store.DeleteServiceProfile(p.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				p.Admission.MaxWaiting = 1
				if _, err := o.store.SaveServiceProfile(p); err != nil {
					t.Fatal(err)
				}
			}
			awaitObservationWaiters(t, o, 0)
			if err := <-done; !errors.Is(err, core.ErrStaleServiceObservation) {
				t.Fatal(err)
			}
			o.mu.Lock()
			defer o.mu.Unlock()
			if len(o.resourceOrder) != 0 || len(o.active) != 2 {
				t.Fatal("stale request retained quota or touched running slots")
			}
		})
	}
}

func TestAdmissionHistoryIsBoundedAndDetached(t *testing.T) {
	o := &serviceObserver{}
	for i := 0; i < 100; i++ {
		release, err := o.acquireObservation(context.Background(), fmt.Sprint(i), false, nil)
		if err != nil {
			t.Fatal(err)
		}
		release()
	}
	state := o.status()
	history := state["recent_admissions"].([]serviceObservationGrant)
	if len(history) != 64 || history[0].Sequence != 37 || history[63].Sequence != 100 || reflect.ValueOf(state["resources"]).Len() != 0 {
		t.Fatal(state)
	}
	history[0].Sequence = 0
	if o.status()["recent_admissions"].([]serviceObservationGrant)[0].Sequence != 37 {
		t.Fatal("status aliases live history")
	}
}
