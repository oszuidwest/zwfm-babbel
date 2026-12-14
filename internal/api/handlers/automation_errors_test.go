package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gorm.io/driver/mysql"
	"gorm.io/gorm"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/services"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

func TestAutomationQueryFailuresUseSharedErrorHandling(t *testing.T) {
	for _, path := range []string{"station", "cache"} {
		for _, cause := range []error{context.Canceled, errors.New("driver connection lost"), fmt.Errorf("query exceeded deadline: %w", context.DeadlineExceeded)} {
			t.Run(path+"/"+cause.Error(), func(t *testing.T) {
				logs := testutil.CaptureLogs(t, slog.LevelDebug)
				db := failingAutomationQueryDB(t, cause)
				alerts := &automationAlertRecorder{}
				h := NewAutomationHandler(services.NewBulletinService(services.BulletinServiceDeps{BulletinRepo: repository.NewBulletinRepository(db), Alerts: alerts}),
					services.NewStationService(repository.NewStationRepository(db)), &config.Config{Automation: config.AutomationConfig{Key: "expected"}}, nil)
				c, rec := newProblemContext(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				wantStatus, wantLevel := http.StatusInternalServerError, "ERROR"
				if errors.Is(cause, context.Canceled) {
					cancel()
					wantStatus, wantLevel = utils.StatusClientClosedRequest, "DEBUG"
				} else if errors.Is(cause, context.DeadlineExceeded) {
					wantStatus = http.StatusGatewayTimeout
				}
				c.Request = httptest.NewRequestWithContext(ctx, http.MethodGet, "/public/stations/7/bulletin.wav?key=expected&max_age=60", nil)
				c.Params = gin.Params{{Key: "id", Value: "7"}}
				if path == "station" {
					h.GetPublicBulletin(c)
				} else {
					h.lookupFreshBulletin(c, ctx, 7, time.Minute)
				}
				if rec.Code != wantStatus {
					t.Fatalf("status = %d, want %d", rec.Code, wantStatus)
				}
				var record map[string]any
				if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record["level"] != wantLevel {
					t.Fatalf("logs = %s; want one %s record", logs, wantLevel)
				}
				if wantLevel == "ERROR" && record["cause"] != cause.Error() {
					t.Fatalf("record = %v; want the original cause", record)
				}
				// Only a known station gets an alert: the cache lookup runs after
				// the station check, a failed station check names no station.
				wantKeys := []string{}
				if wantLevel == "ERROR" && path == "cache" {
					wantKeys = []string{"bulletin:station:7"}
				}
				if !slices.Equal(alerts.keys(), wantKeys) {
					t.Fatalf("alerts = %+v; want keys %q", alerts.events, wantKeys)
				}
			})
		}
	}
}

func failingAutomationQueryDB(t *testing.T, cause error) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(mysql.New(mysql.Config{DSN: "babbel@unix(" + filepath.Join(t.TempDir(), "none.sock") + ")/babbel", SkipInitializeWithVersion: true}),
		&gorm.Config{DryRun: true, DisableAutomaticPing: true, SkipDefaultTransaction: true})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.Callback().Query().Before("gorm:query").Register("test:fail-query", func(tx *gorm.DB) { _ = tx.AddError(cause) }); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestAutomationCanceledLockWaitIsNotServerFailure(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelDebug)
	svc := services.NewBulletinService(services.BulletinServiceDeps{})
	release, err := svc.LockStation(t.Context(), 7)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	h := NewAutomationHandler(svc, nil, &config.Config{Automation: config.AutomationConfig{GenerationTimeout: time.Minute}}, nil)
	c, rec := newProblemContext(t)
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodGet, "/public/stations/7/bulletin.wav", nil)
	h.getOrGenerateBulletin(c, &bulletinRequest{stationID: 7}, 0)
	var record map[string]any
	if rec.Code != utils.StatusClientClosedRequest || json.Unmarshal(logs.Bytes(), &record) != nil || record["level"] != "DEBUG" {
		t.Fatalf("status = %d, logs = %s", rec.Code, logs)
	}
}

func TestHandleServiceError_TimeoutLogsCauseAndRoute(t *testing.T) {
	for _, database := range []bool{false, true} {
		t.Run(fmt.Sprint(database), func(t *testing.T) {
			logs := testutil.CaptureLogs(t, slog.LevelDebug)
			cause := fmt.Errorf("driver read stalled: %w", context.DeadlineExceeded)
			err := cause
			resource := "Operation"
			if database {
				err = apperrors.Database("Bulletin", "query", cause)
				resource = "Bulletin"
			}
			router := gin.New()
			router.GET("/bulletins/:id", func(c *gin.Context) { handleServiceError(c, err, resource) })
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/bulletins/7?key=secret", nil))
			var record map[string]any
			if rec.Code != http.StatusGatewayTimeout || json.Unmarshal(logs.Bytes(), &record) != nil || record["level"] != "ERROR" ||
				record["resource"] != resource || record["error_type"] != "timeout" || record["route"] != "GET /bulletins/:id" ||
				!strings.Contains(fmt.Sprint(record["cause"]), "deadline exceeded") {
				t.Fatalf("status = %d, logs = %s", rec.Code, logs)
			}
		})
	}
}
