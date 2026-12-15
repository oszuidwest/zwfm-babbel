package scheduler

import (
	"context"
	"errors"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
	"gorm.io/gorm"
)

// databaseAlertKey is the alert of a database that does not answer a ping.
const databaseAlertKey = "database"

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

// check pings the database and maintains the databaseAlertKey alert. It logs
// a failure itself and returns nil, so the runner does not log it again. A
// ping abandoned because ctx was cancelled says nothing about the database
// and is not counted.
func (s *DatabaseHealthService) check(ctx context.Context) error {
	sqlDB, err := s.db.DB()
	if err == nil {
		err = sqlDB.PingContext(ctx)
	}
	if err != nil {
		if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
			return nil
		}
		logger.Error("Database health check failed", "error", err)
		s.alerts.Alert(ctx, notify.Event{
			Key: databaseAlertKey, Summary: "Database connection repeatedly fails", Details: err.Error(),
			RequiresThreshold: true,
		})
		return nil
	}
	s.alerts.Resolve(ctx, databaseAlertKey, "Database connection recovered", "Database ping succeeds again.")
	return nil
}
