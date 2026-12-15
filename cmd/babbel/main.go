// Babbel serves the news bulletin API.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/api"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/database"
	"github.com/oszuidwest/zwfm-babbel/internal/monitoring"
	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/internal/scheduler"
	"github.com/oszuidwest/zwfm-babbel/internal/zabbix"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
	"github.com/oszuidwest/zwfm-babbel/pkg/version"
	"gorm.io/gorm"
)

const (
	debugLogLevel            = 5
	listenAddress            = ":8080"
	serverReadTimeout        = 15 * time.Second
	audioTransferMargin      = 2 * time.Minute
	serverIdleTimeout        = 60 * time.Second
	shutdownTimeout          = 30 * time.Second
	fatalNotificationTimeout = 30 * time.Second
)

func main() {
	showVersion := flag.Bool("version", false, "Show version information")
	checkMigrations := flag.Bool("check-migrations", false, "Report what the database migrations at startup would do, change nothing, and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("babbel %s (commit: %s, built: %s)\n", version.Version, version.Commit, version.BuildTime)
		return
	}
	if *checkMigrations {
		if err := checkDatabaseMigrations(); err != nil {
			log.Printf("Babbel would not start: %v", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		log.Printf("Babbel stopped: %v", err)
		os.Exit(1)
	}
}

// run initializes the application, serves until shutdown, and closes services
// in dependency order.
func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	alerts := notify.New(&cfg.Notifications)
	defer alerts.Close()

	if err := validateConfig(cfg); err != nil {
		notifyCritical(alerts, "startup:configuration", "Babbel configuration failed", err)
		return err
	}
	if err := initLogger(cfg); err != nil {
		notifyCritical(alerts, "startup:logger", "Babbel logger initialization failed", err)
		return err
	}
	if alerts.IsConfigured() {
		logger.Info("Microsoft Graph e-mail notifications configured")
	} else {
		logger.Warn("E-mail notifications are not configured; alerts go to the alert log and to Zabbix when configured", "alert_log", cfg.Notifications.LogPath)
	}

	if err := database.Migrate(context.Background(), cfg); err != nil {
		notifyCritical(alerts, "startup:migrations", "Babbel database migration failed", err)
		return fmt.Errorf("migrate database: %w", err)
	}

	db, err := database.NewGormDB(cfg)
	if err != nil {
		notifyCritical(alerts, "startup:database", "Babbel database startup failed", err)
		return fmt.Errorf("connect to database: %w", err)
	}
	defer closeDatabase(db, alerts)

	router, bulletinWorker, err := api.SetupRouter(db, cfg, alerts)
	if err != nil {
		notifyCritical(alerts, "startup:router", "Babbel router or authentication startup failed", err)
		return fmt.Errorf("setup router: %w", err)
	}

	srv := newServer(cfg, router)
	serverErr, err := startServer(srv)
	if err != nil {
		notifyCritical(alerts, "startup:http-server", "Babbel HTTP server could not start", err)
		return fmt.Errorf("start server: %w", err)
	}
	// Only a Babbel that serves reports its status, so neither a restart loop
	// nor a shutdown keeps Zabbix quiet.
	stopZabbix := startZabbix(cfg, db, alerts)

	bulletinWorker.Start()

	expirationService := scheduler.NewStoryExpirationService(db)
	expirationService.Start()

	cleanupService := scheduler.NewBulletinCleanupService(db, cfg)
	cleanupService.Start()

	databaseHealthService := scheduler.NewDatabaseHealthService(db, alerts)
	databaseHealthService.Start()

	serveErr := waitForShutdown(serverErr)
	stopZabbix()

	logger.Info("Shutting down server...")
	databaseHealthService.Stop()
	cleanupService.Stop()
	expirationService.Stop()
	shutdownErr := shutdownServer(srv)
	workerCtx, cancelWorkers := context.WithTimeout(context.Background(), shutdownTimeout)
	workerShutdownErr := bulletinWorker.Stop(workerCtx)
	cancelWorkers()
	logger.Info("Server exited")

	notifyCritical(alerts, "runtime:http-server", "Babbel HTTP server stopped unexpectedly", serveErr)
	notifyCritical(alerts, "shutdown:http-server", "Babbel graceful shutdown failed", shutdownErr)
	notifyCritical(alerts, "shutdown:bulletin-worker", "Bulletin worker shutdown failed", workerShutdownErr)
	return errors.Join(serveErr, shutdownErr, workerShutdownErr)
}

// checkDatabaseMigrations is a preflight for an update: it prints what this
// version would do to the database at startup, from the same environment.
func checkDatabaseMigrations() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	report, err := database.CheckMigrations(context.Background(), cfg)
	if err != nil {
		return err
	}
	for _, line := range report {
		fmt.Println(line)
	}
	return nil
}

// validateConfig validates settings and creates the required audio directories.
func validateConfig(cfg *config.Config) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate configuration: %w", err)
	}
	if err := cfg.EnsureDirectories(); err != nil {
		return fmt.Errorf("create application directories: %w", err)
	}
	log.Printf("Database config: Host=%s, User=%s, Database=%s",
		cfg.Database.Host, cfg.Database.User, cfg.Database.Database)
	log.Printf("Server config: Address=%s", listenAddress)
	return nil
}

func initLogger(cfg *config.Config) error {
	logLevel := "info"
	if cfg.LogLevel >= debugLogLevel {
		logLevel = "debug"
	}
	if err := logger.Initialize(logLevel, cfg.Environment == config.EnvDevelopment); err != nil {
		return fmt.Errorf("initialize logger: %w", err)
	}
	return nil
}

func closeDatabase(db *gorm.DB, alerts *notify.Service) {
	sqlDB, err := db.DB()
	if err == nil {
		err = sqlDB.Close()
	}
	if err != nil {
		logger.Error("Failed to close database connection", "error", err)
		notifyCritical(alerts, "shutdown:database", "Babbel database shutdown failed", err)
	}
}

func newServer(cfg *config.Config, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:        listenAddress,
		Handler:     handler,
		ReadTimeout: serverReadTimeout,
		IdleTimeout: serverIdleTimeout,
		// Automation needs a timeout each for the station lock and generation.
		WriteTimeout: max(2*cfg.Automation.GenerationTimeout, cfg.TTS.RequestTimeout) + audioTransferMargin,
	}
}

// startServer binds the listener, then serves in the background and reports
// unexpected server errors.
func startServer(srv *http.Server) (<-chan error, error) {
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", srv.Addr)
	if err != nil {
		return nil, err
	}
	logger.Info("Starting Babbel API server", "address", listenAddress, "version", version.Version, "commit", version.Commit)
	serverErr := make(chan error, 1)
	go func() {
		if err := srv.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()
	return serverErr, nil
}

// waitForShutdown blocks until an OS termination signal or server failure.
func waitForShutdown(serverErr <-chan error) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	select {
	case <-ctx.Done():
		return nil
	case err := <-serverErr:
		return err
	}
}

func shutdownServer(srv *http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("Server forced to shutdown", "error", err)
		return err
	}
	return nil
}

// notifyCritical synchronously reports a fatal lifecycle error before exit.
// A nil err is a no-op.
func notifyCritical(alerts *notify.Service, key, summary string, err error) {
	if err == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), fatalNotificationTimeout)
	defer cancel()
	if sendErr := alerts.SendCritical(ctx, notify.Event{
		Key: key, Summary: summary, Details: err.Error(),
	}); sendErr != nil {
		log.Printf("Failed to send critical notification: %v", sendErr)
	}
}

// startZabbix starts pushing the monitoring snapshot when Zabbix is
// configured and returns the function that stops it.
func startZabbix(cfg *config.Config, db *gorm.DB, alerts *notify.Service) func() {
	z := cfg.Zabbix
	if !z.Enabled() {
		return func() {}
	}
	address := net.JoinHostPort(z.Server, strconv.Itoa(z.Port))
	send := func(ctx context.Context, value string) error {
		return zabbix.Send(ctx, address, z.Host, monitoring.StatusKey, value)
	}
	logger.Info("Zabbix monitoring configured", "address", address, "host", z.Host)
	return monitoring.Start(send, monitoring.Stations(db), alerts.ActiveAlerts)
}
