// Package analysis runs advisory model tasks independently of observation and recovery.
package analysis

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"kiki-incident-ai/internal/core"
)

var ErrFull = errors.New("analysis queue is full; retry with fresh evidence")
var ErrClosed = errors.New("analysis queue is closed")

type Options struct{ Capacity, Workers int }
type Task struct {
	Job         core.AnalysisJob
	Timeout     time.Duration
	MinInterval time.Duration
	Run         func(context.Context) (core.AnalysisResult, error)
	Current     func() bool
}
type Status struct {
	Queued    int    `json:"queued"`
	Running   int    `json:"running"`
	Capacity  int    `json:"capacity"`
	Workers   int    `json:"workers"`
	Rejected  uint64 `json:"rejected"`
	LastError string `json:"last_error,omitempty"`
}
type Queue struct {
	wg        sync.WaitGroup
	closeDone chan struct{}
	mu        sync.Mutex
	view      atomic.Pointer[Status]
	ctx       context.Context
	cancel    context.CancelFunc
	store     *core.Store
	pending   []Task
	active    int
	options   Options
	wake      chan struct{}
	changed   chan struct{}
	closed    bool
	rejected  uint64
	lastError string
}

func New(ctx context.Context, store *core.Store, options Options) (*Queue, error) {
	if options.Capacity == 0 {
		options.Capacity = 64
	}
	if options.Workers == 0 {
		options.Workers = 1
	}
	if options.Capacity < 1 || options.Capacity > 256 || options.Workers < 1 || options.Workers > 8 {
		return nil, errors.New("analysis capacity must be 1..256 and workers 1..8")
	}
	if err := store.RecoverAnalysisJobs(); err != nil {
		return nil, err
	}
	child, cancel := context.WithCancel(ctx)
	q := &Queue{ctx: child, cancel: cancel, store: store, options: options, wake: make(chan struct{}, options.Workers), changed: make(chan struct{}), closeDone: make(chan struct{})}
	q.publishLocked()
	q.wg.Add(options.Workers)
	for i := 0; i < options.Workers; i++ {
		go q.worker()
	}
	go func() { <-child.Done(); q.Close() }()
	return q, nil
}

func (q *Queue) notifyLocked() { q.publishLocked(); close(q.changed); q.changed = make(chan struct{}) }

// Submit coalesces queued work by resource key. An active task is never allowed
// to publish over a newer request. Submitting never waits for inference.
func (q *Queue) Submit(task Task) (core.AnalysisJob, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.ctx.Err() != nil {
		return core.AnalysisJob{}, ErrClosed
	}
	if task.Run == nil {
		return core.AnalysisJob{}, errors.New("analysis handler required")
	}
	previous, ok := q.store.LatestAnalysis(task.Job.Key)
	// Scheduled work shares a per-key budget even when each poll has a new ID.
	// Manual requests, config changes and different signals bypass the interval.
	retryStale := previous.State == "stale" && (task.Job.Kind == "discussion" && !reflect.DeepEqual(previous.Observations, task.Job.Observations) ||
		task.Job.Kind == "node" && task.Job.ObservationID != "" && previous.ObservationID != task.Job.ObservationID)
	if ok && !retryStale && task.MinInterval > 0 && task.Job.SignalVersion != "" && previous.SignalVersion == task.Job.SignalVersion && previous.ConfigVersion == task.Job.ConfigVersion && previous.State != "interrupted" && previous.State != "cancelled" {
		if previous.State == "queued" || previous.State == "running" || time.Since(previous.QueuedAt) < task.MinInterval {
			return previous, nil
		}
	}
	if ok && previous.InputVersion == task.Job.InputVersion {
		if previous.State == "succeeded" || (previous.State == "queued" || previous.State == "running") && previous.ObservationID == task.Job.ObservationID && reflect.DeepEqual(previous.Observations, task.Job.Observations) {
			return previous, nil
		}
		if previous.State == "failed" && time.Since(previous.FinishedAt) < 30*time.Second {
			return previous, nil
		}
	}
	index := -1
	for i := range q.pending {
		if q.pending[i].Job.Key == task.Job.Key {
			index = i
			break
		}
	}
	if index < 0 && len(q.pending) >= q.options.Capacity {
		q.rejected++
		q.publishLocked()
		return core.AnalysisJob{}, ErrFull
	}
	job, err := q.store.QueueAnalysis(task.Job)
	if err != nil {
		return core.AnalysisJob{}, err
	}
	task.Job = job
	if task.Timeout <= 0 {
		task.Timeout = 25 * time.Second
	}
	if index >= 0 {
		q.pending[index] = task
	} else {
		q.pending = append(q.pending, task)
	}
	q.notifyLocked()
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return job, nil
}

func (q *Queue) worker() {
	defer q.wg.Done()
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return
		}
		if len(q.pending) == 0 {
			q.mu.Unlock()
			select {
			case <-q.ctx.Done():
				return
			case <-q.wake:
			}
			continue
		}
		task := q.pending[0]
		q.pending = q.pending[1:]
		q.active++
		q.notifyLocked()
		q.mu.Unlock()
		q.execute(task)
		q.mu.Lock()
		q.active--
		q.notifyLocked()
		q.mu.Unlock()
	}
}

func run(ctx context.Context, task Task) (result core.AnalysisResult, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("analysis handler panic: %v", p)
		}
	}()
	return task.Run(ctx)
}

func (q *Queue) execute(task Task) {
	if err := q.store.StartAnalysis(task.Job.ID); err != nil {
		q.recordError(err)
		return
	}
	if !q.store.AnalysisInputsCurrent(task.Job) || task.Current != nil && !task.Current() {
		if err := q.store.FinishAnalysis(task.Job.ID, "cancelled", core.AnalysisResult{}, "analysis inputs or settings changed before execution", false); err != nil {
			q.recordError(err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(q.ctx, task.Timeout)
	result, err := run(ctx, task)
	state, detail := "succeeded", ""
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	cancel()
	if err != nil {
		state, detail = "failed", err.Error()
		if q.ctx.Err() != nil {
			state = "cancelled"
		}
	}
	current := task.Current == nil || task.Current()
	if err := q.store.FinishAnalysis(task.Job.ID, state, result, detail, current); err != nil {
		q.recordError(err)
	}
}

func (q *Queue) recordError(err error) {
	q.mu.Lock()
	q.lastError = err.Error()
	q.publishLocked()
	q.mu.Unlock()
}
func (q *Queue) publishLocked() {
	q.view.Store(&Status{len(q.pending), q.active, q.options.Capacity, q.options.Workers, q.rejected, q.lastError})
}
func (q *Queue) Status() Status {
	if v := q.view.Load(); v != nil {
		return *v
	}
	return Status{}
}
func (q *Queue) WaitIdle(ctx context.Context) error {
	for {
		q.mu.Lock()
		idle, changed := len(q.pending) == 0 && q.active == 0, q.changed
		q.mu.Unlock()
		if idle {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}
func (q *Queue) Close() {
	q.mu.Lock()
	if q.closed {
		done := q.closeDone
		q.mu.Unlock()
		<-done
		return
	}
	q.closed = true
	q.cancel()
	pending := q.pending
	q.pending = nil
	q.notifyLocked()
	q.mu.Unlock()
	for _, task := range pending {
		if err := q.store.FinishAnalysis(task.Job.ID, "cancelled", core.AnalysisResult{}, "analysis worker stopped", true); err != nil {
			q.recordError(err)
		}
	}
	q.wg.Wait()
	close(q.closeDone)
}
