package api

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/api/handlers"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/auth"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"gorm.io/gorm"
)

func TestAuthSingletonGETsRejectQueryBeforeReadingSession(t *testing.T) {
	t.Parallel()
	h := &AuthHandlers{}
	for name, handler := range map[string]gin.HandlerFunc{"current session": h.GetCurrentUser, "auth config": h.GetAuthConfig} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/singleton?fields=x", nil)
			handler(c) // No session middleware or service: validation must run first.
			var problem struct {
				Errors []apperrors.FieldError `json:"errors"`
			}
			if rec.Code != http.StatusUnprocessableEntity || json.Unmarshal(rec.Body.Bytes(), &problem) != nil ||
				len(problem.Errors) != 1 || problem.Errors[0].Field != "fields" || problem.Errors[0].Code != "unknown_field" {
				t.Fatalf("response = %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// Health checks may carry arbitrary probe parameters, so /health on the real
// engine answers them instead of failing query validation. An active alert
// is counted and keeps the 200. The access log leaves out a check that passes
// and keeps one that fails.
func TestHealthStillIgnoresQueryKeys(t *testing.T) {
	cfg := &config.Config{Auth: config.AuthConfig{Method: config.AuthMethodLocal}}
	authService, err := auth.NewService(buildAuthConfig(cfg), nil)
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	gin.SetMode(gin.TestMode)
	var accessLog bytes.Buffer
	defaultWriter := gin.DefaultWriter
	gin.DefaultWriter = &accessLog
	t.Cleanup(func() { gin.DefaultWriter = defaultWriter })
	router := setupEngine(cfg, authService)
	sqlDB := sql.OpenDB(pingableConnector{})
	t.Cleanup(func() { _ = sqlDB.Close() })
	alerts := notify.New(nil)
	alerts.Alert(t.Context(), notify.Event{Key: "database", Summary: "Database unavailable"})
	registerHealthRoute(router, &gorm.DB{Config: &gorm.Config{ConnPool: sqlDB}}, alerts)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health?foo=bar", nil))
	var body handlers.HealthResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil ||
		body.Status != "ok" || body.Service != "babbel-api" || body.Alerts != 1 {
		t.Fatalf("response = %d %s, want the health check's 200 ok", rec.Code, rec.Body)
	}
	if accessLog.Len() != 0 {
		t.Fatalf("access log = %q, want no line for a passed health check", accessLog.String())
	}

	_ = sqlDB.Close() // Every ping now fails.
	router.GET("/other", func(*gin.Context) {})
	for _, path := range []string{"/health", "/other"} {
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	}
	if got := accessLog.String(); strings.Count(got, "\n") != 2 || !strings.Contains(got, "| 503 |") || !strings.Contains(got, "| 200 |") {
		t.Fatalf("access log = %q, want a line for the failed health check and one for the other path", got)
	}
}

// pingableConnector opens connections that do nothing. Getting one is enough
// for sql.DB.PingContext, so the health check's database probe succeeds.
type pingableConnector struct{}

func (pingableConnector) Connect(context.Context) (driver.Conn, error) { return pingableConn{}, nil }
func (pingableConnector) Driver() driver.Driver                        { return nil }

type pingableConn struct{}

func (pingableConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (pingableConn) Close() error                        { return nil }
func (pingableConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }
