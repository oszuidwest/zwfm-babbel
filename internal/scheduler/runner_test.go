package scheduler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
)

type schedulerAlertRecorder struct {
	events   []notify.Event
	resolved []string
}

func (a *schedulerAlertRecorder) Alert(_ context.Context, event notify.Event) {
	a.events = append(a.events, event)
}

func (a *schedulerAlertRecorder) Resolve(_ context.Context, key, _, _ string) {
	a.resolved = append(a.resolved, key)
}

// errorRecords counts the ERROR records in logs.
func errorRecords(logs *bytes.Buffer) int {
	return bytes.Count(logs.Bytes(), []byte(`"level":"ERROR"`))
}

// A failed run, a panic, an expired deadline and a cancellation Stop did not
// cause each log one error.
func TestRunnerLogsFailures(t *testing.T) {
	for name, fn := range map[string]func(context.Context) error{
		"error":        func(context.Context) error { return errors.New("job failed") },
		"panic":        func(context.Context) error { panic("boom") },
		"deadline":     func(context.Context) error { return context.DeadlineExceeded },
		"cancellation": func(context.Context) error { return context.Canceled },
	} {
		t.Run(name, func(t *testing.T) {
			logs := testutil.CaptureLogs(t, slog.LevelError)
			newRunner("test job", time.Hour, time.Second, fn).runOnce(t.Context())
			if errorRecords(logs) != 1 {
				t.Fatalf("logs = %s, want one ERROR record", logs)
			}
		})
	}
}

func TestRunnerStopCancelsAndWaitsForRunningJob(t *testing.T) {
	for name, failure := range map[string]error{"cancellation only": nil, "joined failure": errors.New("storage unreadable")} {
		t.Run(name, func(t *testing.T) {
			logs := testutil.CaptureLogs(t, slog.LevelError)
			started, result := make(chan struct{}), make(chan error, 1)
			r := newRunner("stopping job", time.Hour, 2*time.Second, func(ctx context.Context) error {
				close(started)
				<-ctx.Done()
				result <- ctx.Err()
				return errors.Join(failure, fmt.Errorf("query: %w", ctx.Err()))
			})
			go r.Start()
			<-started
			r.Stop()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("job context = %v, want cancellation by Stop", err)
				}
			default:
				t.Fatal("Stop returned while the job was still running")
			}
			// Shutdown alone is silent; a failure joined with it still logs.
			if want := failure != nil; (errorRecords(logs) == 1) != want || errorRecords(logs) > 1 {
				t.Fatalf("logs = %s; want an error only for the joined failure", logs)
			}
		})
	}
}

func TestRunnerStopDuringTickerJobDoesNotLog(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelError)
	started := make(chan struct{})
	runs := 0
	r := newRunner("ticker job", time.Millisecond, time.Second, func(ctx context.Context) error {
		runs++
		if runs == 1 {
			return nil
		}
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	r.Start()
	<-started
	r.Stop()
	if runs != 2 || errorRecords(logs) != 0 {
		t.Fatalf("runs = %d, logs = %s; shutdown must not log an error", runs, logs)
	}
}

func TestRunnerStartTwiceRunsOneLoop(t *testing.T) {
	runs := 0
	r := newRunner("started twice", time.Hour, time.Second, func(context.Context) error {
		runs++
		return nil
	})

	r.Start()
	r.Start()
	r.Stop() // A second loop would close done again and panic.
	if runs != 1 {
		t.Fatalf("runs = %d, want 1", runs)
	}
}
