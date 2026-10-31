package core

import (
	"context"
	"sync"
	"time"
)

type NodeWork struct {
	Host      string    `json:"host"`
	Kind      string    `json:"kind"`
	StartedAt time.Time `json:"started_at"`
	Waiting   int       `json:"waiting"`
}
type nodeWorkGate struct {
	gate   chan struct{}
	status NodeWork
}

// All remote writers share a gate identified by the actual SSH destination.
// Waiting respects the caller's timeout/cancellation; approval is checked again
// by each executor after this gate is acquired.
func (s *Store) AcquireNodeWork(ctx context.Context, host, target, kind string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.workMu.Lock()
	if s.work == nil {
		s.work = map[string]*nodeWorkGate{}
	}
	g := s.work[target]
	if g == nil {
		g = &nodeWorkGate{gate: make(chan struct{}, 1)}
		s.work[target] = g
	}
	g.status.Waiting++
	s.workMu.Unlock()
	select {
	case g.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-g.gate
			s.workMu.Lock()
			g.status.Waiting--
			s.workMu.Unlock()
			return nil, err
		}
		s.workMu.Lock()
		g.status.Waiting--
		g.status.Host = host
		g.status.Kind = kind
		g.status.StartedAt = time.Now().UTC()
		s.workMu.Unlock()
		var once sync.Once
		return func() {
			once.Do(func() {
				s.workMu.Lock()
				g.status.Host = ""
				g.status.Kind = ""
				g.status.StartedAt = time.Time{}
				s.workMu.Unlock()
				<-g.gate
			})
		}, nil
	case <-ctx.Done():
		s.workMu.Lock()
		g.status.Waiting--
		s.workMu.Unlock()
		return nil, ctx.Err()
	}
}
func (s *Store) NodeWorkStatus() []NodeWork {
	s.workMu.Lock()
	defer s.workMu.Unlock()
	out := []NodeWork{}
	for _, g := range s.work {
		if g.status.Kind != "" || g.status.Waiting > 0 {
			out = append(out, g.status)
		}
	}
	return out
}
