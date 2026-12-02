package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

type NodeWork struct {
	Host      string           `json:"host"`
	Kind      string           `json:"kind"`
	StartedAt time.Time        `json:"started_at"`
	Waiting   int              `json:"waiting"`
	Waiters   []NodeWorkWaiter `json:"waiters,omitempty"`
}

type NodeWorkWaiter struct {
	Host  string `json:"host"`
	Kind  string `json:"kind"`
	JobID string `json:"job_id,omitempty"`
}

type NodeWorkRequest struct {
	Host, Target, Kind, JobID string
}

type nodeWorkGate struct {
	owner *nodeWorkTicket
	at    time.Time
	queue []*nodeWorkTicket
}

type nodeWorkTicket struct {
	requests map[string]NodeWorkRequest
	slots    chan struct{}
}

func (t *nodeWorkTicket) hasCapacity() bool {
	return t.slots == nil || len(t.slots) < cap(t.slots)
}

func (g *nodeWorkGate) firstAdmissible() *nodeWorkTicket {
	for _, t := range g.queue {
		if t.hasCapacity() {
			return t
		}
	}
	return nil
}

type nodeWorkLease struct {
	store  *Store
	target string
	ticket *nodeWorkTicket
}

type nodeWorkLeaseKey struct{}

func nodeWorkTarget(target string) string {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		index := strings.LastIndexByte(target, ':')
		if index < 0 {
			return target
		}
		host, port = target[:index], target[index+1:]
		if _, err := netip.ParseAddr(host); err != nil {
			return target
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return target
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	} else {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
	}
	return net.JoinHostPort(host, strconv.Itoa(n))
}

// AcquireNodeWork shares the same target gate with grouped jobs. A workflow
// holding an explicit lease can call its usual single-target executor.
func (s *Store) AcquireNodeWork(ctx context.Context, host, target, kind string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if lease, ok := ctx.Value(nodeWorkLeaseKey{}).(nodeWorkLease); ok && lease.store == s {
		if err := s.CheckNodeWorkTarget(ctx, target); err != nil {
			return nil, err
		}
		return func() {}, nil
	}
	return s.AcquireNodeWorkGroup(ctx, []NodeWorkRequest{{Host: host, Target: target, Kind: kind}})
}

// CheckNodeWorkTarget guards calls that resolve the target again within a lease.
func (s *Store) CheckNodeWorkTarget(ctx context.Context, target string) error {
	if lease, ok := ctx.Value(nodeWorkLeaseKey{}).(nodeWorkLease); ok && lease.store == s {
		s.workMu.Lock()
		defer s.workMu.Unlock()
		gate := s.work[lease.target]
		if nodeWorkTarget(target) != lease.target || gate == nil || gate.owner != lease.ticket {
			return errors.New("노드 작업 잠금의 대상이 변경되었거나 만료됐습니다")
		}
	}
	return nil
}

func (s *Store) HoldNodeWork(ctx context.Context, host, target, kind string, wait time.Duration) (context.Context, func(), error) {
	waitCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	ticket, release, err := s.acquireNodeWork(waitCtx, []NodeWorkRequest{{Host: host, Target: target, Kind: kind}}, nil)
	if err != nil {
		return ctx, nil, err
	}
	return context.WithValue(ctx, nodeWorkLeaseKey{}, nodeWorkLease{s, nodeWorkTarget(target), ticket}), release, nil
}

func (s *Store) AcquireNodeWorkGroup(ctx context.Context, requests []NodeWorkRequest) (func(), error) {
	if len(requests) == 0 {
		return func() {}, ctx.Err()
	}
	_, release, err := s.acquireNodeWork(ctx, requests, nil)
	return release, err
}

// AcquireLimitedNodeWork admits a node and a scan slot together. The caller
// supplies a buffered channel managed exclusively through this Store.
func (s *Store) AcquireLimitedNodeWork(ctx context.Context, request NodeWorkRequest, slots chan struct{}) (func(), error) {
	if cap(slots) == 0 {
		return nil, errors.New("node work limit must have capacity")
	}
	_, release, err := s.acquireNodeWork(ctx, []NodeWorkRequest{request}, slots)
	return release, err
}

// Grouped jobs queue on every target together and acquire all or none.
// A shared enqueue order prevents cycles between overlapping groups.
func (s *Store) acquireNodeWork(ctx context.Context, requests []NodeWorkRequest, slots chan struct{}) (*nodeWorkTicket, func(), error) {
	ticket := &nodeWorkTicket{requests: make(map[string]NodeWorkRequest, len(requests)), slots: slots}
	for _, request := range requests {
		key := nodeWorkTarget(request.Target)
		if _, exists := ticket.requests[key]; !exists {
			ticket.requests[key] = request
		}
	}
	s.workMu.Lock()
	if err := ctx.Err(); err != nil {
		s.workMu.Unlock()
		return nil, nil, err
	}
	if s.work == nil {
		s.work = make(map[string]*nodeWorkGate)
	}
	for key := range ticket.requests {
		gate := s.work[key]
		if gate == nil {
			gate = &nodeWorkGate{}
			s.work[key] = gate
		}
		gate.queue = append(gate.queue, ticket)
	}
	for {
		if err := ctx.Err(); err != nil {
			for key := range ticket.requests {
				gate := s.work[key]
				i := slices.Index(gate.queue, ticket)
				gate.queue = slices.Delete(gate.queue, i, i+1)
				if gate.owner == nil && len(gate.queue) == 0 {
					delete(s.work, key)
				}
			}
			s.signalNodeWork()
			s.workMu.Unlock()
			return nil, nil, err
		}
		ready := true
		for key := range ticket.requests {
			gate := s.work[key]
			if gate.owner != nil || gate.firstAdmissible() != ticket {
				ready = false
				break
			}
		}
		if ready {
			if slots != nil {
				slots <- struct{}{}
			}
			now := time.Now().UTC()
			for key := range ticket.requests {
				gate := s.work[key]
				gate.owner, gate.at = ticket, now
				i := slices.Index(gate.queue, ticket)
				gate.queue = slices.Delete(gate.queue, i, i+1)
			}
			s.workMu.Unlock()
			return ticket, func() {
				s.workMu.Lock()
				defer s.workMu.Unlock()
				released := false
				for key := range ticket.requests {
					if gate := s.work[key]; gate != nil && gate.owner == ticket {
						gate.owner, gate.at = nil, time.Time{}
						released = true
						if len(gate.queue) == 0 {
							delete(s.work, key)
						}
					}
				}
				if released && slots != nil {
					<-slots
				}
				s.signalNodeWork()
			}, nil
		}
		if s.workChanged == nil {
			s.workChanged = make(chan struct{})
		}
		changed := s.workChanged
		s.workMu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
		s.workMu.Lock()
	}
}

func (s *Store) signalNodeWork() {
	if s.workChanged != nil {
		close(s.workChanged)
		s.workChanged = nil
	}
}

func (s *Store) NodeWorkStatus() []NodeWork {
	s.workMu.Lock()
	defer s.workMu.Unlock()
	out := []NodeWork{}
	for key, gate := range s.work {
		row := NodeWork{StartedAt: gate.at, Waiting: len(gate.queue)}
		if gate.owner != nil {
			request := gate.owner.requests[key]
			row.Host, row.Kind = request.Host, request.Kind
		}
		for _, t := range gate.queue {
			request := t.requests[key]
			row.Waiters = append(row.Waiters, NodeWorkWaiter{request.Host, request.Kind, request.JobID})
		}
		if row.Host == "" && len(row.Waiters) > 0 {
			row.Host = row.Waiters[0].Host
		}
		out = append(out, row)
	}
	return out
}
