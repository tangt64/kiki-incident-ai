package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"kiki-incident-ai/internal/core"
)

func TestDryRunHTTPWaitsForObservationContention(t *testing.T) {
	for _, target := range []struct {
		owner, mode, user string
		uid               int
	}{
		{"alice", "rootless", "alice", 1001}, {"bob", "rootless", "bob", 1002},
		{"root", "rootful", "root", 0}, {"root", "rootful", "operator", 1005},
	} {
		for _, capacity := range []bool{false, true} {
			t.Run(target.user+map[bool]string{false: "/resource", true: "/capacity"}[capacity], func(t *testing.T) {
				f := newRecoveryFixture(t, target.owner, target.mode, target.user)
				read := f.o.remote
				f.o.remote = func(ctx context.Context, a string, c sshCredential, args ...string) ([]byte, error) {
					if strings.Contains(args[0], "Read-only identity/tools/capability") {
						return preflightAnswer(target.user, target.uid, target.user == "operator", "passed"), nil
					}
					return read(ctx, a, c, args...)
				}
				before := f.o.store.ServiceRecoveryView(f.p.ID)
				observations := f.o.store.ServiceObservations(f.p.ID, 100)
				release := sync.OnceFunc(occupyObservation(t, f, capacity))
				defer release()
				mux := http.NewServeMux()
				registerServiceRecovery(mux, f.runtime)
				req := httptest.NewRequest("POST", "/api/service-profiles/"+f.p.ID+"/recovery/dry-run", strings.NewReader(`{"profile_version":"`+f.p.Version+`"}`))
				req = req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{Role: "operator"}))
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() { w := httptest.NewRecorder(); mux.ServeHTTP(w, req); done <- w }()
				select {
				case w := <-done:
					t.Fatalf("transient contention returned immediately: %d %s", w.Code, w.Body.String())
				case <-time.After(80 * time.Millisecond):
				}
				if !reflect.DeepEqual(before, f.o.store.ServiceRecoveryView(f.p.ID)) || f.executed.Load() != 0 {
					t.Fatal("waiting changed recovery state")
				}
				release()
				select {
				case w := <-done:
					var report servicePreflight
					if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil || !report.Eligible || report.Executed || !report.DryRun {
						t.Fatalf("%d %s", w.Code, w.Body.String())
					}
				case <-time.After(3 * time.Second):
					t.Fatal("dry-run did not resume after observation release")
				}
				if !reflect.DeepEqual(before, f.o.store.ServiceRecoveryView(f.p.ID)) || !reflect.DeepEqual(observations, f.o.store.ServiceObservations(f.p.ID, 100)) || f.executed.Load() != 0 {
					t.Fatal("dry-run changed ledger or executed recovery")
				}
			})
		}
	}
}

func TestManualInspectionHTTPWaitsForObservationCapacity(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		return json.Marshal(podmanTestSnapshot("alice"))
	}
	if _, err := o.inspect(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	release := sync.OnceFunc(occupyObservation(t, &recoveryFixture{o: o, p: p}, true))
	defer release()
	mux := http.NewServeMux()
	registerServiceProfiles(mux, o.store, testAnalysisQueue(t, o.store), o)
	req := httptest.NewRequest("POST", "/api/service-profiles/"+p.ID+"/inspect", nil)
	req = req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{Role: "operator"}))
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { w := httptest.NewRecorder(); mux.ServeHTTP(w, req); done <- w }()
	select {
	case w := <-done:
		t.Fatalf("inspection abandoned capacity conflict: %d %s", w.Code, w.Body.String())
	case <-time.After(80 * time.Millisecond):
	}
	release()
	select {
	case w := <-done:
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("inspection did not resume")
	}
}

func awaitObservationWaiters(t *testing.T, o *serviceObserver, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		o.mu.Lock()
		count := len(o.waiting)
		o.mu.Unlock()
		if count == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("waiting count did not reach %d: %+v", n, o.status())
}

type admissionAnswer struct {
	release func()
	err     error
}

func enqueueObservation(o *serviceObserver, ctx context.Context, key string) <-chan admissionAnswer {
	done := make(chan admissionAnswer, 1)
	go func() { r, e := o.acquireObservation(ctx, key, true, nil); done <- admissionAnswer{r, e} }()
	return done
}
func admissionResult(t *testing.T, done <-chan admissionAnswer) admissionAnswer {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("admission did not complete")
		return admissionAnswer{}
	}
}

func TestObservationAdmissionFIFOAndPeriodicCannotOvertake(t *testing.T) {
	o := &serviceObserver{}
	hold1, _ := o.acquireObservation(context.Background(), "held-1", false, nil)
	defer hold1()
	hold2, _ := o.acquireObservation(context.Background(), "held-2", false, nil)
	first := enqueueObservation(o, context.Background(), "alice")
	awaitObservationWaiters(t, o, 1)
	second := enqueueObservation(o, context.Background(), "bob")
	awaitObservationWaiters(t, o, 2)
	// A background read must yield whether the older waiter is still queued or
	// has already received the released slot.
	hold2()
	if r, e := o.acquireObservation(context.Background(), "new-watch", false, nil); e == nil {
		r()
		t.Fatal("periodic read overtook queued requests")
	}
	a := admissionResult(t, first)
	if a.err != nil {
		t.Fatal(a.err)
	}
	select {
	case b := <-second:
		if b.release != nil {
			b.release()
		}
		a.release()
		t.Fatal("second waiter bypassed first occupied slot")
	default:
	}
	a.release()
	b := admissionResult(t, second)
	if b.err != nil {
		t.Fatal(b.err)
	}
	b.release()
	awaitObservationWaiters(t, o, 0)
}

func TestObservationAdmissionBlockedResourceDoesNotBlockIndependentOwner(t *testing.T) {
	o := &serviceObserver{}
	alice, _ := o.acquireObservation(context.Background(), "rootless/alice/shared", false, nil)
	other, _ := o.acquireObservation(context.Background(), "rootful/root/shared", false, nil)
	a := enqueueObservation(o, context.Background(), "rootless/alice/shared")
	awaitObservationWaiters(t, o, 1)
	b := enqueueObservation(o, context.Background(), "rootless/bob/shared")
	awaitObservationWaiters(t, o, 2)
	other()
	bob := admissionResult(t, b)
	if bob.err != nil {
		t.Fatal(bob.err)
	}
	select {
	case r := <-a:
		if r.release != nil {
			r.release()
		}
		t.Fatal("same owner admitted twice")
	default:
	}
	alice()
	next := admissionResult(t, a)
	if next.err != nil {
		t.Fatal(next.err)
	}
	next.release()
	bob.release()
	awaitObservationWaiters(t, o, 0)
	if len(o.active) != 0 || len(o.slots) != 0 {
		t.Fatal("gate leaked")
	}
}

func TestObservationAdmissionQueueBoundAndCancellationCleanup(t *testing.T) {
	o := &serviceObserver{}
	one, _ := o.acquireObservation(context.Background(), "one", false, nil)
	two, _ := o.acquireObservation(context.Background(), "two", false, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pending := make([]<-chan admissionAnswer, 0, serviceObservationQueueLimit)
	for i := 0; i < serviceObservationQueueLimit; i++ {
		// Fill the global queue using eight independent resources, two each.
		pending = append(pending, enqueueObservation(o, ctx, fmt.Sprintf("waiting-%d", i/2)))
		awaitObservationWaiters(t, o, i+1)
	}
	if r, e := o.acquireObservation(context.Background(), "overflow", true, nil); !errors.Is(e, errServiceObservationQueueFull) {
		if r != nil {
			r()
		}
		t.Fatal(e)
	}
	cancel()
	for _, done := range pending {
		if r := admissionResult(t, done); !errors.Is(r.err, context.Canceled) {
			t.Fatal(r.err)
		}
	}
	awaitObservationWaiters(t, o, 0)
	one()
	two()
	r, e := o.acquireObservation(context.Background(), "after-cancel", true, nil)
	if e != nil {
		t.Fatal(e)
	}
	r()
	if len(o.active) != 0 || len(o.slots) != 0 {
		t.Fatal("cancel leaked capacity")
	}
}

func TestQueuedInspectionCancellationAndProfileRevisionNeverDispatchSSH(t *testing.T) {
	for _, scenario := range []string{"cancel", "deadline", "profile-edit", "profile-delete"} {
		t.Run(scenario, func(t *testing.T) {
			o, p := newPodmanTestObserver(t)
			calls := 0
			o.remote = func(context.Context, string, sshCredential, ...string) ([]byte, error) {
				calls++
				return json.Marshal(podmanTestSnapshot("alice"))
			}
			// Initialize the common gate and then occupy it without calling SSH.
			release1, _ := o.acquireObservation(context.Background(), "held1", false, nil)
			release2, _ := o.acquireObservation(context.Background(), "held2", false, nil)
			release := sync.OnceFunc(func() { release1(); release2() })
			defer release()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario == "deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
			}
			done := make(chan error, 1)
			go func() { _, e := o.inspectInteractive(ctx, p.ID); done <- e }()
			awaitObservationWaiters(t, o, 1)
			expected := core.ErrStaleServiceObservation
			switch scenario {
			case "cancel":
				cancel()
				expected = context.Canceled
			case "deadline":
				expected = context.DeadlineExceeded
			case "profile-edit":
				p.Resource.Name = "new-resource"
				if _, e := o.store.SaveServiceProfile(p); e != nil {
					t.Fatal(e)
				}
				release()
			case "profile-delete":
				if e := o.store.DeleteServiceProfile(p.ID); e != nil {
					t.Fatal(e)
				}
				release()
			}
			select {
			case e := <-done:
				if !errors.Is(e, expected) {
					t.Fatal(e)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("queued inspection ignored cancel/revision")
			}
			if calls != 0 {
				t.Fatal("obsolete/cancelled request reached SSH")
			}
			awaitObservationWaiters(t, o, 0)
		})
	}
}

func TestNFSHTTPDryRunWaitsWithoutSaving(t *testing.T) {
	for _, kind := range []string{"nfs-mount", "nfs-export"} {
		t.Run(kind, func(t *testing.T) {
			o, p, snapshot := nfsTestObserver(t, kind)
			user, uid := "alice", 1001
			if kind == "nfs-export" {
				user, uid = "root", 0
			}
			o.remote = func(_ context.Context, _ string, _ sshCredential, args ...string) ([]byte, error) {
				if strings.Contains(args[0], "Read-only identity/tools/capability") {
					return preflightAnswer(user, uid, false, "passed"), nil
				}
				return json.Marshal(snapshot)
			}
			if _, e := o.inspect(context.Background(), p.ID); e != nil {
				t.Fatal(e)
			}
			before := o.store.ServiceRecoveryView(p.ID)
			runtime := newServiceRecovery(o, nil, false)
			release := sync.OnceFunc(occupyObservation(t, &recoveryFixture{o: o, p: p}, true))
			defer release()
			mux := http.NewServeMux()
			registerServiceRecovery(mux, runtime)
			req := httptest.NewRequest("POST", "/api/service-profiles/"+p.ID+"/recovery/dry-run", strings.NewReader(`{"profile_version":"`+p.Version+`"}`))
			req = req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{Role: "operator"}))
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { w := httptest.NewRecorder(); mux.ServeHTTP(w, req); done <- w }()
			awaitObservationWaiters(t, o, 1)
			release()
			select {
			case w := <-done:
				var report servicePreflight
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil || report.Outcome != "no_recovery_needed" || report.Executed {
					t.Fatalf("%d %s", w.Code, w.Body.String())
				}
			case <-time.After(3 * time.Second):
				t.Fatal("NFS dry-run did not resume")
			}
			if !reflect.DeepEqual(before, o.store.ServiceRecoveryView(p.ID)) {
				t.Fatal("NFS dry-run saved state")
			}
		})
	}
}

func TestObservationHTTPErrorsDistinguishOverloadDeadlineAndConflict(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		retry  bool
	}{
		{errServiceObservationQueueFull, 429, true}, {errServiceResourceQueueFull, 429, true}, {errServicePreflightCapacity, 429, true},
		{context.DeadlineExceeded, 504, false}, {context.Canceled, 408, false}, {core.ErrStaleServiceObservation, 409, false},
	} {
		w := httptest.NewRecorder()
		serviceObservationHTTPError(w, tc.err)
		if w.Code != tc.status || (w.Header().Get("Retry-After") != "") != tc.retry {
			t.Fatal(tc, w.Code, w.Header())
		}
	}
	f := newRecoveryFixture(t, "alice", "rootless", "alice")
	f.runtime.preflightSlots <- struct{}{}
	f.runtime.preflightSlots <- struct{}{}
	mux := http.NewServeMux()
	registerServiceRecovery(mux, f.runtime)
	req := httptest.NewRequest("POST", "/api/service-profiles/"+f.p.ID+"/recovery/dry-run", strings.NewReader(`{"profile_version":"`+f.p.Version+`"}`))
	req = req.WithContext(context.WithValue(req.Context(), principalKey{}, issuedToken{Role: "operator"}))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || f.executed.Load() != 0 {
		t.Fatal(w.Code, w.Body.String())
	}
}
