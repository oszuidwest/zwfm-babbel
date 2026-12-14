package scheduler

import (
	"context"
	"errors"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
	"gorm.io/gorm"
)

// DatabaseAlertKey is the alert of a database that does not answer a ping.
const DatabaseAlertKey = "database"

// CheckDatabase pings the database and maintains the DatabaseAlertKey alert.
// The /health endpoint passes notify.Discard, so only the periodic health
// service counts toward the alert. A ping abandoned because the caller
// cancelled ctx says nothing about the database and is not counted.
func CheckDatabase(ctx context.Context, db *gorm.DB, alerts notify.Alerter) error {
	alerts = notify.OrDiscard(alerts)
	sqlDB, err := db.DB()
	if err == nil {
		err = sqlDB.PingContext(ctx)
	}
	if err != nil {
		if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
			return err
		}
		logger.Error("Database health check failed", "error", err)
		alerts.Alert(ctx, notify.Event{
			Key: DatabaseAlertKey, Summary: "Database connection repeatedly fails", Details: err.Error(),
			RequiresThreshold: true,
		})
		return err
	}
	alerts.Resolve(ctx, DatabaseAlertKey, "Database connection recovered", "Database ping succeeds again.")
	return nil
}

// DatabaseHealthService detects connection loss independently of HTTP traffic.
type DatabaseHealthService struct {
	db     *gorm.DB
	alerts notify.Alerter
	runner *runner
}

// NewDatabaseHealthService returns a stopped database health monitor.
func NewDatabaseHealthService(db *gorm.DB, alerts notify.Alerter) *DatabaseHealthService {
	alerts = notify.OrDiscard(alerts)
	s := &DatabaseHealthService{db: db, alerts: alerts}
	s.runner = newRunner("database health service", time.Minute, 10*time.Second, s.check)
	return s
}

// Start begins periodic health checks.
func (s *DatabaseHealthService) Start() { s.runner.Start() }

// Stop gracefully shuts down the health monitor.
func (s *DatabaseHealthService) Stop() { s.runner.Stop() }

// check delegates database-specific alerting without raising a duplicate runner alert.
func (s *DatabaseHealthService) check(ctx context.Context) error {
	// CheckDatabase logs and alerts itself; return nil so the runner does not
	// log the failure again.
	_ = CheckDatabase(ctx, s.db, s.alerts)
	return nil
}
