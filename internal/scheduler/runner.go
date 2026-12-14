package scheduler

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// runner executes a job immediately on Start and then at a fixed interval in a
// background goroutine until Stop is called. Each run receives a context that
// is cancelled after runTimeout or by Stop. A run that returns an error or
// panics logs an error.
type runner struct {
	name       string
	interval   time.Duration
	runTimeout time.Duration
	fn         func(ctx context.Context) error

	ctx       context.Context // cancelled by Stop
	cancel    context.CancelFunc
	done      chan struct{}
	startOnce sync.Once
	stopOnce  sync.Once
}

// newRunner returns a stopped runner that executes fn every interval.
func newRunner(name string, interval, runTimeout time.Duration, fn func(ctx context.Context) error) *runner {
	ctx, cancel := context.WithCancel(context.Background())
	return &runner{
		name:       name,
		interval:   interval,
		runTimeout: runTimeout,
		fn:         fn,
		ctx:        ctx,
		cancel:     cancel,
		done:       make(chan struct{}),
	}
}

// Start runs the job immediately and then every interval in a background
// goroutine. Later calls do nothing.
func (r *runner) Start() {
	r.startOnce.Do(func() {
		r.runOnce(r.ctx)

		go func() {
			defer close(r.done)
			ticker := time.NewTicker(r.interval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					r.runOnce(r.ctx)
				case <-r.ctx.Done():
					return
				}
			}
		}()
	})
}

// runOnce executes the job with a per-run timeout context.
func (r *runner) runOnce(parent context.Context) {
	if parent.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, r.runTimeout)
	defer cancel()
	defer func() {
		if recovered := recover(); recovered != nil {
			logger.Error("Scheduler job panicked", "service", r.name, "panic", recovered)
		}
	}()
	if err := r.fn(ctx); err != nil {
		if parent.Err() != nil && onlyCanceled(err) {
			return // Stop cancelled the job; this is not an operational failure.
		}
		logger.Error("Scheduler job failed", "service", r.name, "error", err)
	}
}

// Stop cancels the active job and waits at most five seconds for the loop to
// exit.
func (r *runner) Stop() {
	r.stopOnce.Do(func() {
		logger.Info("Stopping " + r.name)
		r.cancel()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
			logger.Info("Shutdown timeout", "service", r.name)
		}
	})
}

// onlyCanceled reports whether err consists of cancellations only, so a
// failure joined with Stop's cancellation still logs.
func onlyCanceled(err error) bool {
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		for _, inner := range joined.Unwrap() {
			if !onlyCanceled(inner) {
				return false
			}
		}
		return true
	}
	return errors.Is(err, context.Canceled)
}
