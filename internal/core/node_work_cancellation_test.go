package core

import (
	"context"
	"path/filepath"
	"testing"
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
