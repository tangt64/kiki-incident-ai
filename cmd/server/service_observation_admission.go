package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"kiki-incident-ai/internal/core"
)

const serviceObservationQueueLimit = 16

var errServiceObservationQueueFull = errors.New("service observation waiting queue is full")
var errServiceResourceQueueFull = errors.New("service resource observation waiting queue is full")
var errServicePreflightCapacity = errors.New("service dry-run capacity reached")

type serviceObservationWaiter struct{ key string }

type serviceObservationGrant struct {
	Sequence uint64 `json:"sequence"`
	Key      string `json:"resource_key"`
}

// Admission alone is retried; collection and recovery commands are never replayed.
// FIFO within a resource; round robin between runnable resources. Only pending
// keys occupy the ring, so cancellation/deletion never leaves a phantom turn.
// All providers, aliases, interactive reads and periodic/recovery reads share it.
func (s *serviceObserver) acquireObservation(ctx context.Context, key string, wait bool, check func(context.Context) error) (func(), error) {
	started := time.Now()
	waited := false
	if wait {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
	}
	validate := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if check != nil {
			return check(ctx)
		}
		return nil
	}
	if err := validate(); err != nil {
		return nil, err
	}
	var ticket *serviceObservationWaiter
	limit := s.resourceWaitingLimit(key)
	s.mu.Lock()
	if s.active == nil {
		s.active = map[string]bool{}
	}
	if s.slots == nil {
		s.slots = make(chan struct{}, 2)
	}
	if wait {
		count := 0
		for _, w := range s.waiting {
			if w.key == key {
				count++
			}
		}
		if count >= limit {
			s.resourceRejections++
			s.mu.Unlock()
			return nil, errServiceResourceQueueFull
		}
		if len(s.waiting) >= serviceObservationQueueLimit {
			s.queueRejections++
			s.mu.Unlock()
			return nil, errServiceObservationQueueFull
		}
		ticket = &serviceObservationWaiter{key: key}
		s.waiting = append(s.waiting, ticket)
		if count == 0 {
			s.resourceOrder = append(s.resourceOrder, key)
		}
	}
	s.mu.Unlock()
	remove := func() {
		for i, w := range s.waiting {
			if w == ticket {
				s.waiting = append(s.waiting[:i], s.waiting[i+1:]...)
				break
			}
		}
		for _, w := range s.waiting {
			if w.key == key {
				return
			}
		}
		s.removeResourceTurn(key)
	}
	if ticket != nil {
		defer func() { s.mu.Lock(); remove(); s.mu.Unlock() }()
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := validate(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		available := !s.active[key] && len(s.slots) < cap(s.slots)
		next := s.nextObservationWaiter()
		if available && (next == ticket || ticket == nil && next == nil) {
			if waited && time.Since(started) > s.maxAdmissionWait {
				s.maxAdmissionWait = time.Since(started)
			}
			s.slots <- struct{}{}
			s.active[key] = true
			s.admissionSequence++
			s.admissionGrants = append(s.admissionGrants, serviceObservationGrant{s.admissionSequence, key})
			if len(s.admissionGrants) > 64 {
				s.admissionGrants = s.admissionGrants[len(s.admissionGrants)-64:]
			}
			if ticket != nil {
				remove()
				// Spend this resource's turn on grant, not completion. Long and
				// short SSH reads cannot reorder other resources' pending turns.
				for _, w := range s.waiting {
					if w.key == key {
						s.removeResourceTurn(key)
						s.resourceOrder = append(s.resourceOrder, key)
						break
					}
				}
			}
			s.mu.Unlock()
			return func() { s.mu.Lock(); delete(s.active, key); <-s.slots; s.mu.Unlock() }, nil
		}
		busy := s.active[key]
		if wait && !waited {
			s.queuedAdmissions++
			waited = true
		}
		s.mu.Unlock()
		if !wait {
			if busy {
				return nil, errServiceResourceObservationBusy
			}
			return nil, errServiceObservationCapacity
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (s *serviceObserver) resourceWaitingLimit(key string) int {
	if s.store == nil {
		return core.DefaultServiceResourceWaiting
	}
	return s.store.ServiceResourceWaitingLimit(key)
}

// mu must be held by the caller.
func (s *serviceObserver) removeResourceTurn(key string) {
	for i, k := range s.resourceOrder {
		if k == key {
			s.resourceOrder = append(s.resourceOrder[:i], s.resourceOrder[i+1:]...)
			return
		}
	}
}

func (s *serviceObserver) nextObservationWaiter() *serviceObservationWaiter {
	for _, key := range s.resourceOrder {
		if !s.active[key] {
			for _, w := range s.waiting {
				if w.key == key {
					return w
				}
			}
		}
	}
	return nil
}

func serviceObservationHTTPError(w http.ResponseWriter, err error) {
	status := http.StatusConflict
	switch {
	case errors.Is(err, errServiceResourceQueueFull), errors.Is(err, errServiceObservationQueueFull), errors.Is(err, errServicePreflightCapacity):
		status = http.StatusTooManyRequests
		w.Header().Set("Retry-After", "1")
		reason := "global_queue_full"
		if errors.Is(err, errServiceResourceQueueFull) {
			reason = "resource_queue_full"
		}
		if errors.Is(err, errServicePreflightCapacity) {
			reason = "dry_run_capacity"
		}
		w.Header().Set("X-Service-Admission-Rejection", reason)
	case errors.Is(err, context.DeadlineExceeded):
		status = http.StatusGatewayTimeout
	case errors.Is(err, context.Canceled):
		status = http.StatusRequestTimeout
	}
	http.Error(w, err.Error(), status)
}
