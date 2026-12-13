package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// migrationLockWait is how long a second instance waits for the first to
// finish migrating.
const migrationLockWait = time.Minute

// createLedger creates the table that records the versions a database has.
const createLedger = `CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INT       NOT NULL PRIMARY KEY,
    applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)`

// Migrate brings the database schema up to the version this Babbel has.
func Migrate(ctx context.Context, cfg *config.Config) error {
	_, err := runMigrations(ctx, cfg, false)
	return err
}

// CheckMigrations reports what Migrate would do, without changing the
// database. It fails where Migrate would refuse to start.
func CheckMigrations(ctx context.Context, cfg *config.Config) ([]string, error) {
	return runMigrations(ctx, cfg, true)
}

func runMigrations(ctx context.Context, cfg *config.Config, planOnly bool) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.Database.MigrationTimeout)
	defer cancel()

	db, err := openMigrationDB(cfg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	report, err := func() ([]string, error) {
		conn, err := db.Conn(ctx)
		if err != nil {
			return nil, fmt.Errorf("connect to database for migrations: %w", err)
		}
		defer func() { _ = conn.Close() }()
		return migrate(ctx, conn, migrations, planOnly, migrationLockWait)
	}()
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("the migrations did not finish within %s (BABBEL_DB_MIGRATION_TIMEOUT): %w", cfg.Database.MigrationTimeout, err)
	}
	return report, err
}

// openMigrationDB opens a pool next to the application pool. An ALTER TABLE
// on a large table may take longer than the read deadline that bounds a
// request; the migration timeout bounds the whole run instead.
func openMigrationDB(cfg *config.Config) (*sql.DB, error) {
	migrationCfg := *cfg
	migrationCfg.Database.ReadTimeout, migrationCfg.Database.WriteTimeout = 0, 0
	db, err := sql.Open("mysql", mysqlDSN(&migrationCfg))
	if err != nil {
		return nil, fmt.Errorf("open database for migrations: %w", err)
	}
	return db, nil
}

// migrate runs on one connection, because the lock belongs to the connection
// that took it. A plan run only reads, so it takes no lock.
func migrate(ctx context.Context, conn *sql.Conn, steps []migration, planOnly bool, lockWait time.Duration) (report []string, err error) {
	if !planOnly {
		if err := lockMigrations(ctx, conn, lockWait); err != nil {
			return nil, err
		}
		// The release stays within the migration timeout. MySQL also ends the
		// lock with the session, which closing the pool ends.
		defer func() { err = errors.Join(err, unlockMigrations(ctx, conn)) }()
	}

	plan, err := planRun(ctx, conn, steps)
	if err != nil {
		return nil, err
	}
	if planOnly {
		return plan.describe(), nil
	}
	plan.logWarnings()
	if err := executePlan(ctx, conn, plan); err != nil {
		return nil, err
	}
	logger.Info("Database schema is up to date", "version", plan.current)
	return nil, nil
}

// executePlan makes the changes planRun decided on. A step is recorded as
// -version before its first statement and as version after its last, so a
// step that stopped halfway, also one the server finished after Babbel gave
// up, never runs again unseen.
func executePlan(ctx context.Context, conn *sql.Conn, plan migrationPlan) error {
	if plan.create || plan.adopt {
		var statements []string
		if plan.create {
			logger.Info("Creating the schema in the empty database", "version", baseVersion)
			statements = baseSchema
		}
		statements = slices.Concat(statements, []string{createLedger, fmt.Sprintf("INSERT INTO schema_migrations (version) VALUES (%d)", baseVersion)})
		if err := execStatements(ctx, conn, statements, baseVersion); err != nil {
			return err
		}
	}
	for _, step := range plan.run {
		statements := slices.Concat(
			[]string{fmt.Sprintf("INSERT INTO schema_migrations (version) VALUES (%d)", -step.version)},
			step.statements,
			[]string{fmt.Sprintf("UPDATE schema_migrations SET version = %d, applied_at = CURRENT_TIMESTAMP WHERE version = %d", step.version, -step.version)})
		if err := execStatements(ctx, conn, statements, step.version); err != nil {
			return fmt.Errorf("%w; later migrations were not applied", err)
		}
		logger.Info("Applied database migration", "version", step.version)
	}
	return nil
}

func execStatements(ctx context.Context, conn *sql.Conn, statements []string, version int) error {
	for _, statement := range statements {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("apply migration %d: %w", version, err)
		}
	}
	return nil
}

// pendingMigrations returns the steps the database has not recorded. It
// refuses a database with a step that stopped halfway, one that records a
// version this Babbel does not have or one after a missing version, and one
// without baseVersion, which Babbel records first.
func pendingMigrations(steps []migration, applied map[int]bool) ([]migration, error) {
	for version := range applied {
		if version < 0 {
			return nil, fmt.Errorf("schema_migrations records %d: migration %d started and did not finish. Babbel changes nothing. If another Babbel instance is migrating, wait until it is done and check again; otherwise the migration stopped halfway: compare the database with migration %d in internal/database/schema.go of the Babbel version that started it, complete it by hand and change that record to %d",
				version, -version, -version, -version)
		}
	}
	unknown := maps.Clone(applied)
	delete(unknown, baseVersion)
	var pending []migration
	for _, step := range steps {
		delete(unknown, step.version)
		switch {
		case !applied[step.version]:
			pending = append(pending, step)
		case len(pending) > 0:
			return nil, fmt.Errorf("the database records migration %d but not %d before it, which Babbel never leaves. Babbel changes nothing", step.version, pending[0].version)
		}
	}
	if len(unknown) > 0 {
		var versions []string
		for _, version := range slices.Sorted(maps.Keys(unknown)) {
			versions = append(versions, fmt.Sprintf("%d", version))
		}
		return nil, fmt.Errorf("the database records migration %s, which this Babbel version does not have: run the Babbel version that applied it, or a newer one", strings.Join(versions, ", "))
	}
	if !applied[baseVersion] {
		return nil, fmt.Errorf("schema_migrations does not record version %d, which Babbel records first, so Babbel did not fill it. Babbel changes nothing", baseVersion)
	}
	return pending, nil
}

// migrationLockName is per database, so Babbel instances on other databases of
// the same server do not wait for each other. MySQL allows 64 characters.
const migrationLockName = "LEFT(CONCAT('babbel.migrate.', DATABASE()), 64)"

func lockMigrations(ctx context.Context, conn *sql.Conn, wait time.Duration) error {
	var got sql.NullInt64
	// #nosec G202 -- the concatenated expression is a constant.
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK("+migrationLockName+", ?)", int(wait/time.Second)).Scan(&got); err != nil {
		return fmt.Errorf("take the migration lock: %w", err)
	}
	if !got.Valid || got.Int64 != 1 {
		return fmt.Errorf("another Babbel instance kept the migration lock for longer than %s; start again once it has finished migrating", wait)
	}
	return nil
}

func unlockMigrations(ctx context.Context, conn *sql.Conn) error {
	// #nosec G202 -- the concatenated expression is a constant.
	if _, err := conn.ExecContext(ctx, "DO RELEASE_LOCK("+migrationLockName+")"); err != nil {
		return fmt.Errorf("release the migration lock: %w", err)
	}
	return nil
}

// baseTables maps each table to whether its character set is not utf8mb4.
// Every table but a view counts, such as a MariaDB system-versioned one, so a
// database that holds data is never taken for empty.
func baseTables(ctx context.Context, conn *sql.Conn) (map[string]bool, error) {
	return queryMap[string, bool](ctx, conn, `SELECT TABLE_NAME, COALESCE(TABLE_COLLATION, '') NOT LIKE 'utf8mb4%' FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE NOT LIKE '%VIEW'`)
}

func appliedVersions(ctx context.Context, conn *sql.Conn) (map[int]bool, error) {
	return queryMap[int, bool](ctx, conn, "SELECT version, TRUE FROM schema_migrations")
}

// queryMap maps the first column of every row to the second.
func queryMap[K comparable, V any](ctx context.Context, conn *sql.Conn, query string, args ...any) (map[K]V, error) {
	rows, err := conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("read the schema: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := map[K]V{}
	for rows.Next() {
		var key K
		var value V
		if err := rows.Scan(&key, &value); err != nil {
			return nil, fmt.Errorf("read the schema: %w", err)
		}
		result[key] = value
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the schema: %w", err)
	}
	return result, nil
}
