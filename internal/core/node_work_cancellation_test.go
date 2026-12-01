package core

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestCanceledNodeWorkCannotAcquireFreeGate(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 100; i++ {
		release, e := s.AcquireNodeWork(ctx, "n", "192.0.2.1:22", "execute")
		if e == nil {
			release()
			t.Fatal("canceled caller acquired execution gate")
		}
	}
	if len(s.NodeWorkStatus()) != 0 {
		t.Fatal("cancellation left active work")
	}
}

func TestNodeWorkGroupCancellationDoesNotHoldPartialTargets(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 4*time.Second)
	defer stop()
	a, err := s.AcquireNodeWork(ctx, "a", "EXAMPLE.TEST:22", "autopilot-recovery")
	if err != nil {
		t.Fatal(err)
	}
	defer a()
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		release, err := s.AcquireNodeWorkGroup(waitCtx, []NodeWorkRequest{
			{Host: "b", Target: "[::ffff:192.0.2.10]:22", Kind: "museum-check", JobID: "fixture"},
			{Host: "alias-a", Target: "example.test.:22", Kind: "museum-check", JobID: "fixture"},
		})
		if err == nil {
			release()
		}
		result <- err
	}()
	for {
		rows := s.NodeWorkStatus()
		if len(rows) == 2 {
			for _, row := range rows {
				if row.Waiting != 1 || row.Host == "b" && row.Kind != "" {
					t.Fatalf("group acquired a partial target: %+v", rows)
				}
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("group is not waiting: %+v", rows)
		}
		time.Sleep(time.Millisecond)
	}
	c, err := s.AcquireNodeWork(ctx, "c", "192.0.2.20:22", "museum-check")
	if err != nil {
		t.Fatal("independent target was blocked", err)
	}
	c()
	cancel()
	if err := <-result; err != context.Canceled {
		t.Fatalf("waiting job was not canceled: %v", err)
	}
	b, err := s.AcquireNodeWork(ctx, "b", "192.0.2.10:22", "museum-check")
	if err != nil {
		t.Fatal("cancellation did not free target B", err)
	}
	b()
	a()
	if rows := s.NodeWorkStatus(); len(rows) != 0 {
		t.Fatalf("remaining gates: %+v", rows)
	}
}
