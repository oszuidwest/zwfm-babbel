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

// migrateOptions controls one migration run.
type migrateOptions struct {
	// apply permits schema changes. Without it, the run only checks that the
	// database has every migration this version ships.
	apply    bool
	lockWait time.Duration
}

// Migrate brings the database schema up to the version this Babbel ships, or,
// with BABBEL_DB_AUTO_MIGRATE=false, checks that it is there already.
func Migrate(ctx context.Context, cfg *config.Config) error {
	db, err := openMigrationDB(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("connect to database for migrations: %w", err)
	}
	defer func() { _ = conn.Close() }()

	return migrate(ctx, conn, migrations.Files, migrateOptions{apply: cfg.Database.AutoMigrate, lockWait: migrationLockWait})
}

// openMigrationDB opens a pool next to the application pool. The snapshot and
// the migrations are files of many statements, and an ALTER TABLE on a large
// table may take longer than the read deadline that bounds a request.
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
// that took it.
func migrate(ctx context.Context, conn *sql.Conn, files fs.FS, opts migrateOptions) (err error) {
	shipped, err := listMigrations(files)
	if err != nil {
		return err
	}
	if err := lockMigrations(ctx, conn, opts.lockWait); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlockMigrations(context.WithoutCancel(ctx), conn)) }()

	if err := prepareTracking(ctx, conn, files, shipped, opts.apply); err != nil {
		return err
	}
	applied, err := appliedVersions(ctx, conn)
	if err != nil {
		return err
	}
	pending, err := planMigrations(shipped, applied)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		logger.Info("Database schema is up to date", "version", shipped[len(shipped)-1].version)
		return nil
	}
	if !opts.apply {
		return fmt.Errorf("the database lacks %s: apply them in this order as migrations/README.md describes, or start with BABBEL_DB_AUTO_MIGRATE=true", migrationNames(pending))
	}
	for _, m := range pending {
		if err := applyMigration(ctx, conn, files, m); err != nil {
			return err
		}
	}
	return nil
}

// prepareTracking makes sure the database records its migrations: it loads
// the snapshot into an empty database, and the baseline into one that was
// migrated by hand up to 021.
func prepareTracking(ctx context.Context, conn *sql.Conn, files fs.FS, shipped []migration, apply bool) error {
	tables, err := baseTables(ctx, conn)
	if err != nil {
		return err
	}
	switch {
	case len(tables) == 0:
		if !apply {
			return fmt.Errorf("the database is empty: load migrations/%s, or start with BABBEL_DB_AUTO_MIGRATE=true", snapshotFile)
		}
		logger.Info("Loading the schema into the empty database", "file", snapshotFile)
		if err := execFile(ctx, conn, files, snapshotFile); err != nil {
			return err
		}
		return recordShipped(ctx, conn, shipped)
	case tables["schema_migrations"]:
		return nil
	}

	return baselineManualDatabase(ctx, conn, files, shipped, tables, apply)
}

// baselineManualDatabase records the migrations of a database that has the
// tables but does not record its migrations: one loaded from an older
// snapshot or migrated by hand, after checking that its schema matches 021.
func baselineManualDatabase(ctx context.Context, conn *sql.Conn, files fs.FS, shipped []migration, tables map[string]bool, apply bool) error {
	schema, err := readSchemaFacts(ctx, conn, tables)
	if err != nil {
		return err
	}
	if problems := checkManualSchema(schema); len(problems) > 0 {
		return manualSchemaError(ctx, conn, schema, problems)
	}
	if !apply {
		return fmt.Errorf("the database does not record its migrations yet: load migrations/%s once, or start with BABBEL_DB_AUTO_MIGRATE=true", baselineFile)
	}
	if err := execFile(ctx, conn, files, baselineFile); err != nil {
		return err
	}
	logger.Info("Recorded the migrations of a database migrated by hand", "first", 1, "last", lastManualVersion, "file", baselineFile)

	for _, m := range shipped {
		probe, ok := presentBeforeTracking[m.version]
		if !ok || !probe.presentIn(schema) {
			continue
		}
		if _, err := conn.ExecContext(ctx, "INSERT IGNORE INTO schema_migrations (version) VALUES (?)", m.version); err != nil {
			return fmt.Errorf("record migrations/%s: %w", m.name, err)
		}
		logger.Info("Recorded a migration the database already has", "file", m.name)
	}
	return nil
}

func manualSchemaError(ctx context.Context, conn *sql.Conn, schema schemaFacts, problems []string) error {
	if missingTables(schema) {
		hasData, err := holdsData(ctx, conn, schema.tables)
		if err != nil {
			return err
		}
		if !hasData {
			return fmt.Errorf("the database holds part of Babbel's tables, no stations and no users, which a first start that stopped while loading migrations/%s leaves behind (%s). Drop its tables or recreate the database, then start Babbel again",
				snapshotFile, strings.Join(problems, "; "))
		}
	}
	return fmt.Errorf("the database does not record its migrations and its schema does not match migration %03d, so Babbel cannot tell which migrations it has: %s. Apply the missing migrations by hand as migrations/README.md describes, then start Babbel again. If this is a new install whose first start failed, empty the database instead",
		lastManualVersion, strings.Join(problems, "; "))
}

// applyMigration runs one file and records it. MySQL commits each DDL
// statement on its own, so a file that fails halfway stays half applied and
// is not recorded.
func applyMigration(ctx context.Context, conn *sql.Conn, files fs.FS, m migration) error {
	if err := execFile(ctx, conn, files, m.name); err != nil {
		return fmt.Errorf("%w; later migrations were not applied", err)
	}
	if _, err := conn.ExecContext(ctx, "INSERT IGNORE INTO schema_migrations (version) VALUES (?)", m.version); err != nil {
		return fmt.Errorf("record migrations/%s: %w", m.name, err)
	}
	logger.Info("Applied database migration", "file", m.name)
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
// not ship, and one that lacks a migration from before Babbel applied its own.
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
	if len(manual) > 0 {
		return nil, fmt.Errorf("the database does not record %s; Babbel does not apply migrations up to %03d by itself, so apply them by hand as migrations/README.md describes and record them in schema_migrations",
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
func queryStrings(ctx context.Context, conn *sql.Conn, query string) (map[string]bool, error) {
	rows, err := conn.QueryContext(ctx, query)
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
