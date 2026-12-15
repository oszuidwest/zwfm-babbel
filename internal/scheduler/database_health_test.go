package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"gorm.io/gorm"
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

func TestDatabaseHealthDeadlineStillNotifies(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	alerts := &schedulerAlertRecorder{}
	if err := NewDatabaseHealthService(offlineDB(t), alerts).check(ctx); !errors.Is(err, context.DeadlineExceeded) || len(alerts.events) != 1 {
		t.Fatalf("check = %v, events = %+v; want a deadline to count", err, alerts.events)
	}
	if got := alerts.events[0]; got.Key != "database" || !got.RequiresThreshold {
		t.Fatalf("event = %+v, want a thresholded database alert", got)
	}
}

func TestDatabaseHealthCancellationWithLiveContextNotifies(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelDebug)
	db := dialDB(t, func(context.Context, string, string) (net.Conn, error) { return nil, context.Canceled })
	alerts := &schedulerAlertRecorder{}
	NewDatabaseHealthService(db, alerts).runner.runOnce(t.Context())
	if len(alerts.events) != 1 || errorRecords(logs) != 1 {
		t.Fatalf("events = %+v, logs = %s; want one event and one error for a cancellation the caller did not ask for", alerts.events, logs)
	}
}

func TestDatabaseHealthShutdownCancellationDoesNotNotify(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelDebug)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	alerts := &schedulerAlertRecorder{}
	s := NewDatabaseHealthService(offlineDB(t), alerts)
	if err := s.check(ctx); err != nil || len(alerts.events) != 0 || len(alerts.resolved) != 0 || logs.Len() != 0 {
		t.Fatalf("check = %v, events = %+v, resolved = %v, logs = %s", err, alerts.events, alerts.resolved, logs)
	}
}

func TestDatabaseHealthIndependentFailureStillNotifiesDuringStop(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	alerts := &schedulerAlertRecorder{}
	s := NewDatabaseHealthService(&gorm.DB{Config: &gorm.Config{}}, alerts)
	if err := s.check(ctx); !errors.Is(err, gorm.ErrInvalidDB) || len(alerts.events) != 1 || alerts.events[0].Details != gorm.ErrInvalidDB.Error() {
		t.Fatalf("check = %v, events = %+v; want independent invalid-database error", err, alerts.events)
	}
}

// dialDB returns a database whose connection attempts call dial.
func dialDB(t *testing.T, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *gorm.DB {
	t.Helper()
	cfg := mysql.NewConfig()
	cfg.DialFunc = dial
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := sql.OpenDB(connector)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return &gorm.DB{Config: &gorm.Config{ConnPool: sqlDB}}
}
