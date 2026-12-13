package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/migrations"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

const (
	snapshotFile = "001_complete_schema.sql"
	baselineFile = "schema_migrations_baseline.sql"
	// lastManualVersion is the last migration from before Babbel applied its
	// own. Babbel never runs it or an earlier one: some of them need a stopped
	// server, a session variable or manual cleanup.
	lastManualVersion = 21
	// migrationLockWait is how long a second instance waits for the first to
	// finish migrating.
	migrationLockWait = time.Minute
)

var migrationFileName = regexp.MustCompile(`^(\d{3})_.+\.sql$`)

// migration is one numbered SQL file.
type migration struct {
	version int
	name    string
}

// migrateMode says what a run may do to the database.
type migrateMode int

const (
	// modeApply changes the schema.
	modeApply migrateMode = iota
	// modeVerify changes nothing and refuses a database that is not up to
	// date. BABBEL_DB_AUTO_MIGRATE=false selects it.
	modeVerify
	// modePlan changes nothing and reports what modeApply would do.
	modePlan
)

// migrateOptions controls one migration run.
type migrateOptions struct {
	mode     migrateMode
	lockWait time.Duration
}

// Migrate brings the database schema up to the version this Babbel ships, or,
// with BABBEL_DB_AUTO_MIGRATE=false, checks that it is there already.
func Migrate(ctx context.Context, cfg *config.Config) error {
	mode := modeApply
	if !cfg.Database.AutoMigrate {
		mode = modeVerify
	}
	_, err := runMigrations(ctx, cfg, mode)
	return err
}

// CheckMigrations reports what Migrate would do, without changing the
// database. It fails where Migrate would refuse to start.
func CheckMigrations(ctx context.Context, cfg *config.Config) ([]string, error) {
	return runMigrations(ctx, cfg, modePlan)
}

func runMigrations(ctx context.Context, cfg *config.Config, mode migrateMode) ([]string, error) {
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
		return migrate(ctx, conn, migrations.Files, migrateOptions{mode: mode, lockWait: migrationLockWait})
	}()
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("the migrations did not finish within %s (BABBEL_DB_MIGRATION_TIMEOUT): %w", cfg.Database.MigrationTimeout, err)
	}
	return report, err
}

// openMigrationDB opens a pool next to the application pool. The snapshot and
// the migrations are files of many statements, and an ALTER TABLE on a large
// table may take longer than the read deadline that bounds a request; the
// migration timeout bounds the whole run instead.
func openMigrationDB(cfg *config.Config) (*sql.DB, error) {
	dsn, err := mysql.ParseDSN(mysqlDSN(cfg))
	if err != nil {
		return nil, fmt.Errorf("parse database DSN: %w", err)
	}
	dsn.MultiStatements = true
	dsn.ReadTimeout = 0
	dsn.WriteTimeout = 0
	db, err := sql.Open("mysql", dsn.FormatDSN())
	if err != nil {
		return nil, fmt.Errorf("open database for migrations: %w", err)
	}
	return db, nil
}

// migrate runs on one connection, because the lock belongs to the connection
// that took it. A plan run only reads, so it takes no lock.
func migrate(ctx context.Context, conn *sql.Conn, files fs.FS, opts migrateOptions) (report []string, err error) {
	shipped, err := listMigrations(files)
	if err != nil {
		return nil, err
	}
	if opts.mode != modePlan {
		if err := lockMigrations(ctx, conn, opts.lockWait); err != nil {
			return nil, err
		}
		defer func() { err = errors.Join(err, unlockMigrations(context.WithoutCancel(ctx), conn)) }()
	}

	plan, err := planRun(ctx, conn, shipped)
	if err != nil {
		return nil, err
	}
	switch opts.mode {
	case modePlan:
		return plan.describe(), nil
	case modeVerify:
		plan.logWarnings()
		return nil, plan.verify()
	default:
		plan.logWarnings()
		return nil, executePlan(ctx, conn, files, shipped, plan)
	}
}

// executePlan makes the changes planRun decided on.
func executePlan(ctx context.Context, conn *sql.Conn, files fs.FS, shipped []migration, plan migrationPlan) error {
	if plan.loadSnapshot {
		logger.Info("Loading the schema into the empty database", "file", snapshotFile)
		if err := execFile(ctx, conn, files, snapshotFile); err != nil {
			return err
		}
		if err := recordShipped(ctx, conn, shipped); err != nil {
			return err
		}
		logger.Info("Database schema is up to date", "version", plan.current)
		return nil
	}
	if plan.baseline {
		if err := execFile(ctx, conn, files, baselineFile); err != nil {
			return err
		}
		logger.Info("Recorded the migrations of a database migrated by hand", "first", 1, "last", lastManualVersion, "file", baselineFile)
	}
	for _, m := range plan.present {
		if err := recordVersion(ctx, conn, m); err != nil {
			return err
		}
		logger.Info("Recorded a migration the database already has", "file", m.name)
	}
	for _, m := range plan.run {
		if err := applyMigration(ctx, conn, files, m); err != nil {
			return err
		}
	}
	logger.Info("Database schema is up to date", "version", plan.current)
	return nil
}

// applyMigration runs one file and records it. MySQL commits each DDL
// statement on its own, so a file that fails halfway stays half applied and
// is not recorded.
func applyMigration(ctx context.Context, conn *sql.Conn, files fs.FS, m migration) error {
	if err := execFile(ctx, conn, files, m.name); err != nil {
		return fmt.Errorf("%w; later migrations were not applied", err)
	}
	if err := recordVersion(ctx, conn, m); err != nil {
		return err
	}
	logger.Info("Applied database migration", "file", m.name)
	return nil
}

func recordVersion(ctx context.Context, conn *sql.Conn, m migration) error {
	if _, err := conn.ExecContext(ctx, "INSERT IGNORE INTO schema_migrations (version) VALUES (?)", m.version); err != nil {
		return fmt.Errorf("record migrations/%s: %w", m.name, err)
	}
	return nil
}

// recordShipped records every shipped migration as applied, because the
// snapshot already contains them all. The snapshot records them too, for
// databases that load it without Babbel; this covers a version left out of
// that list.
func recordShipped(ctx context.Context, conn *sql.Conn, shipped []migration) error {
	placeholders := make([]string, len(shipped))
	versions := make([]any, len(shipped))
	for i, m := range shipped {
		placeholders[i] = "(?)"
		versions[i] = m.version
	}
	// #nosec G202 -- only placeholders are concatenated.
	query := "INSERT IGNORE INTO schema_migrations (version) VALUES " + strings.Join(placeholders, ", ")
	if _, err := conn.ExecContext(ctx, query, versions...); err != nil {
		return fmt.Errorf("record the migrations of %s: %w", snapshotFile, err)
	}
	return nil
}

// listMigrations returns the numbered files in version order. The baseline is
// the only other .sql file it accepts: a misnamed migration would otherwise
// never run.
func listMigrations(files fs.FS) ([]migration, error) {
	names, err := fs.Glob(files, "*.sql")
	if err != nil {
		return nil, fmt.Errorf("list migrations: %w", err)
	}
	byVersion := map[int]string{}
	for _, name := range names {
		if name == baselineFile {
			continue
		}
		match := migrationFileName.FindStringSubmatch(name)
		if match == nil {
			return nil, fmt.Errorf("migrations/%s is not named like a migration (NNN_description.sql)", name)
		}
		version, err := strconv.Atoi(match[1])
		if err != nil {
			return nil, fmt.Errorf("migration %s: %w", name, err)
		}
		if other, ok := byVersion[version]; ok {
			return nil, fmt.Errorf("migrations %s and %s share version %03d", other, name, version)
		}
		byVersion[version] = name
	}
	if byVersion[1] != snapshotFile {
		return nil, fmt.Errorf("the migrations lack %s", snapshotFile)
	}
	list := make([]migration, 0, len(byVersion))
	for _, version := range slices.Sorted(maps.Keys(byVersion)) {
		list = append(list, migration{version: version, name: byVersion[version]})
	}
	return list, nil
}

// planMigrations returns the shipped migrations the database has not
// recorded. It refuses a database that records a migration this version does
// not ship, and one that lacks the record of a migration from before Babbel
// applied its own. The messages never advise loading the snapshot, which
// drops every table.
func planMigrations(shipped []migration, applied map[int]bool) ([]migration, error) {
	known := map[int]bool{}
	var pending, manual []migration
	for _, m := range shipped {
		known[m.version] = true
		switch {
		case applied[m.version]:
		case m.version <= lastManualVersion:
			manual = append(manual, m)
		default:
			pending = append(pending, m)
		}
	}
	var unknown []string
	for _, version := range slices.Sorted(maps.Keys(applied)) {
		if !known[version] {
			unknown = append(unknown, fmt.Sprintf("%03d", version))
		}
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("the database records migration %s, which this Babbel version does not ship: run the Babbel version that applied it, or a newer one", strings.Join(unknown, ", "))
	}
	if !applied[1] {
		return nil, errors.New("schema_migrations does not record version 001, so Babbel did not fill it: check which migrations the database has, as migrations/README.md describes, before you change that table")
	}
	if len(manual) > 0 {
		return nil, fmt.Errorf("schema_migrations does not record %s; Babbel does not apply migrations up to %03d itself and cannot tell whether the database has them. Check the database against migrations/README.md, apply what it lacks by hand, and record each version in schema_migrations",
			migrationNames(manual), lastManualVersion)
	}
	return pending, nil
}

func migrationNames(list []migration) string {
	names := make([]string, len(list))
	for i, m := range list {
		names[i] = "migrations/" + m.name
	}
	return strings.Join(names, ", ")
}

func versionsUpTo(last int) map[int]bool {
	versions := map[int]bool{}
	for version := 1; version <= last; version++ {
		versions[version] = true
	}
	return versions
}

func execFile(ctx context.Context, conn *sql.Conn, files fs.FS, name string) error {
	content, err := fs.ReadFile(files, name)
	if err != nil {
		return fmt.Errorf("read migrations/%s: %w", name, err)
	}
	if _, err := conn.ExecContext(ctx, string(content)); err != nil {
		return fmt.Errorf("apply migrations/%s: %w", name, err)
	}
	return nil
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

func baseTables(ctx context.Context, conn *sql.Conn) (map[string]bool, error) {
	return queryStrings(ctx, conn, `SELECT TABLE_NAME FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'`)
}

func appliedVersions(ctx context.Context, conn *sql.Conn) (map[int]bool, error) {
	rows, err := conn.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	applied := map[int]bool{}
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("read schema_migrations: %w", err)
		}
		applied[version] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	return applied, nil
}

// queryStrings returns the first column of every row as a set.
func queryStrings(ctx context.Context, conn *sql.Conn, query string, args ...any) (map[string]bool, error) {
	rows, err := conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("read the schema: %w", err)
	}
	defer func() { _ = rows.Close() }()
	set := map[string]bool{}
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, fmt.Errorf("read the schema: %w", err)
		}
		set[value] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the schema: %w", err)
	}
	return set, nil
}
