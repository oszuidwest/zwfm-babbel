//go:build integration

package database

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/oszuidwest/zwfm-babbel/migrations"
)

// schemaAt021SQL is a database at 021, as hand migrations left it.
//
//go:embed testdata/schema_at_021.sql
var schemaAt021SQL string

var (
	applyAll   = migrateOptions{mode: modeApply, lockWait: time.Second}
	verifyOnly = migrateOptions{mode: modeVerify, lockWait: time.Second}
	planOnly   = migrateOptions{mode: modePlan}
)

// openMigrationConn opens one connection like Migrate does, and puts the
// database back to the snapshot afterwards for the tests that follow.
func openMigrationConn(t *testing.T) *sql.Conn {
	t.Helper()
	conn := migrationConn(t)
	t.Cleanup(func() {
		if err := execFile(context.Background(), conn, migrations.Files, snapshotFile); err != nil {
			t.Errorf("restore snapshot: %v", err)
		}
	})
	return conn
}

func migrationConn(t *testing.T) *sql.Conn {
	t.Helper()
	db, err := openMigrationDB(appConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func dropAllTables(t *testing.T, conn *sql.Conn) {
	t.Helper()
	tables, err := baseTables(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	statements := []string{"SET FOREIGN_KEY_CHECKS = 0"}
	for _, table := range slices.Sorted(maps.Keys(tables)) {
		statements = append(statements, "DROP TABLE `"+table+"`")
	}
	statements = append(statements, "SET FOREIGN_KEY_CHECKS = 1")
	mustExec(t, conn, strings.Join(statements, ";\n"))
}

func hasTable(tables map[string]bool, name string) bool {
	_, ok := tables[name]
	return ok
}

func mustExec(t *testing.T, conn *sql.Conn, query string) {
	t.Helper()
	if _, err := conn.ExecContext(t.Context(), query); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func recorded(t *testing.T, conn *sql.Conn) []int {
	t.Helper()
	applied, err := appliedVersions(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Sorted(maps.Keys(applied))
}

// withExtra returns the shipped files plus extra ones.
func withExtra(t *testing.T, extra fstest.MapFS) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{}
	names, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		content, err := fs.ReadFile(migrations.Files, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	maps.Copy(files, extra)
	return files
}

func TestMigrateRefusesAnEmptyDatabaseWithoutApply(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t, conn)
	cfg := appConfig(t)
	cfg.Database.AutoMigrate = false

	err := Migrate(t.Context(), cfg)
	if err == nil || !strings.Contains(err.Error(), "into the empty database") {
		t.Fatalf("migrate() error = %v, want the empty database refused", err)
	}
	if tables, err := baseTables(t.Context(), conn); err != nil || len(tables) > 0 {
		t.Errorf("tables after a check-only run = %v (%v), want none", tables, err)
	}
}

// manualFiles returns the shipped files up to 021 plus extra ones. A test that
// starts from the current snapshot without schema_migrations uses it, because
// that snapshot may already hold migrations after 021.
func manualFiles(t *testing.T) fstest.MapFS {
	t.Helper()
	files := withExtra(t, nil)
	for name := range files {
		if m := migrationFileName.FindStringSubmatch(name); m != nil && m[1] > fmt.Sprintf("%03d", lastManualVersion) {
			delete(files, name)
		}
	}
	return files
}

// A database migrated by hand has no tracking table, or an empty one when a
// baseline stopped between creating and filling it.
func TestMigrateBaselinesADatabaseMigratedByHand(t *testing.T) {
	for name, untrack := range map[string]string{"no tracking table": "DROP TABLE schema_migrations", "empty tracking table": "DELETE FROM schema_migrations"} {
		t.Run(name, func(t *testing.T) {
			conn := openMigrationConn(t)
			mustExec(t, conn, untrack)
			mustExec(t, conn, "INSERT INTO stations (name) VALUES ('keep on baseline')")

			if _, err := migrate(t.Context(), conn, manualFiles(t), applyAll); err != nil {
				t.Fatal(err)
			}
			var count int
			if err := conn.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM stations WHERE name = 'keep on baseline'").Scan(&count); err != nil || count != 1 {
				t.Fatalf("station after baseline: count=%d, err=%v", count, err)
			}
			if got, want := recorded(t, conn), slices.Sorted(maps.Keys(versionsUpTo(lastManualVersion))); !slices.Equal(got, want) {
				t.Errorf("recorded %v, want %v", got, want)
			}
		})
	}
}

// A refusal records nothing and never advises loading the snapshot, which
// drops every table.
func TestMigrateRefusesADatabaseItCannotBaseline(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*testing.T, *sql.Conn)
		want  string
	}{
		{name: "behind 021", want: "stories.external_id", setup: func(t *testing.T, conn *sql.Conn) {
			mustExec(t, conn, "ALTER TABLE stories DROP INDEX idx_stories_external_id, DROP COLUMN external_id")
		}},
		// A key counts whole, whatever its name: one on another column protects
		// nothing.
		{name: "without a 020 foreign key", want: "stories foreign key (voice_id) references voices (id) on delete RESTRICT", setup: func(t *testing.T, conn *sql.Conn) {
			var name string
			err := conn.QueryRowContext(t.Context(), `SELECT CONSTRAINT_NAME FROM information_schema.KEY_COLUMN_USAGE
				WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'stories' AND COLUMN_NAME = 'voice_id' AND REFERENCED_TABLE_NAME = 'voices'`).Scan(&name)
			if err != nil {
				t.Fatal(err)
			}
			mustExec(t, conn, "ALTER TABLE stories DROP FOREIGN KEY `"+name+"`")
			mustExec(t, conn, "ALTER TABLE voices ADD other_id INT UNIQUE; ALTER TABLE stories ADD FOREIGN KEY (voice_id) REFERENCES voices(other_id) ON DELETE RESTRICT")
		}},
		// 001 drops every table, so a database in use is never taken for empty.
		{name: "in use with a table missing", want: "audit_events.action required", setup: func(t *testing.T, conn *sql.Conn) {
			mustExec(t, conn, "DROP TABLE audit_events; INSERT INTO stations (name) VALUES ('Test')")
		}},
		{name: "one populated table", want: "voices.id", setup: func(t *testing.T, conn *sql.Conn) {
			dropAllTables(t, conn)
			// MariaDB exposes a system-versioned table under its own TABLE_TYPE.
			mustExec(t, conn, "CREATE TABLE stations (id INT PRIMARY KEY) /*M! WITH SYSTEM VERSIONING */; INSERT INTO stations VALUES (1)")
		}},
		{name: "leftover that blocks inserts", want: "bulletin_jobs.target_date required are not in 021 and need a value", setup: func(t *testing.T, conn *sql.Conn) {
			mustExec(t, conn, "ALTER TABLE bulletin_jobs ADD COLUMN target_date DATE NOT NULL")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := openMigrationConn(t)
			mustExec(t, conn, "DROP TABLE schema_migrations")
			tt.setup(t, conn)

			_, err := migrate(t.Context(), conn, manualFiles(t), applyAll)
			refusalOnADatabaseInUse(t, err, tt.want)
			if tables, err := baseTables(t.Context(), conn); err != nil || hasTable(tables, "schema_migrations") {
				t.Errorf("a refused database got schema_migrations (%v)", err)
			}
		})
	}
}

func TestMigrateAppliesPendingMigrationsAndStopsAtAFailure(t *testing.T) {
	conn := openMigrationConn(t)
	files := withExtra(t, fstest.MapFS{
		"900_add_column.sql": {Data: []byte("ALTER TABLE stations ADD COLUMN migrate_test INT NULL;\nINSERT INTO schema_migrations (version) VALUES (900);")},
		// The driver must report a statement after the first that fails.
		"901_broken.sql": {Data: []byte("ALTER TABLE stations ADD COLUMN migrate_half INT NULL;\nALTER TABLE no_such_table ADD COLUMN x INT NULL;\nINSERT INTO schema_migrations (version) VALUES (901);")},
		"902_never.sql":  {Data: []byte("ALTER TABLE stations ADD COLUMN migrate_never INT NULL;")},
	})

	_, err := migrate(t.Context(), conn, files, applyAll)
	if err == nil || !strings.Contains(err.Error(), "migrations/901_broken.sql") {
		t.Fatalf("migrate() error = %v, want one naming 901", err)
	}
	got := recorded(t, conn)
	if !slices.Contains(got, 900) || slices.Contains(got, 901) || slices.Contains(got, 902) {
		t.Errorf("recorded %v, want 900 and not 901 or 902", got)
	}
	columns, err := queryMap[string, bool](t.Context(), conn, `SELECT COLUMN_NAME, TRUE FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'stations'`)
	if err != nil {
		t.Fatal(err)
	}
	if !columns["migrate_test"] || !columns["migrate_half"] || columns["migrate_never"] {
		t.Errorf("stations columns = %v, want migrate_test and migrate_half, not migrate_never", columns)
	}
}

func TestMigrateWithoutApplyNamesTheMissingMigrations(t *testing.T) {
	conn := openMigrationConn(t)
	// The file only records itself, so the test sees it if verify ran it.
	files := withExtra(t, fstest.MapFS{
		"900_add_column.sql": {Data: []byte("INSERT INTO schema_migrations (version) VALUES (900);")},
	})

	_, err := migrate(t.Context(), conn, files, verifyOnly)
	if err == nil || !strings.Contains(err.Error(), "migrations/900_add_column.sql") {
		t.Fatalf("migrate() error = %v, want one naming 900", err)
	}
	if slices.Contains(recorded(t, conn), 900) {
		t.Error("a check-only run recorded 900")
	}
}

func TestMigrateRefusesAMigrationItDoesNotShip(t *testing.T) {
	conn := openMigrationConn(t)
	mustExec(t, conn, "INSERT INTO schema_migrations (version) VALUES (999)")

	_, err := migrate(t.Context(), conn, migrations.Files, applyAll)
	refusalOnADatabaseInUse(t, err, "records migration 999")
}

func TestMigrateWaitsForAnotherInstance(t *testing.T) {
	conn := openMigrationConn(t)
	other := migrationConn(t)
	if err := lockMigrations(t.Context(), other, time.Second); err != nil {
		t.Fatal(err)
	}

	_, err := migrate(t.Context(), conn, migrations.Files, applyAll)
	if err == nil || !strings.Contains(err.Error(), "another Babbel instance") {
		t.Fatalf("migrate() error = %v, want the lock refused", err)
	}

	if err := unlockMigrations(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate(t.Context(), conn, migrations.Files, applyAll); err != nil {
		t.Errorf("migrate() after the other released the lock: %v", err)
	}
}

// schemaSignature describes the tables, columns, indexes, foreign keys and
// checks of the database, independent of the order they were created in.
func schemaSignature(t *testing.T, conn *sql.Conn) map[string]bool {
	t.Helper()
	rows, err := queryMap[string, bool](t.Context(), conn, `SELECT CONCAT_WS(' ', 'table', TABLE_NAME, TABLE_COLLATION), TRUE FROM information_schema.TABLES
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'
		UNION ALL
		SELECT CONCAT_WS(' ', 'column', TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, '<none>'), EXTRA,
			COALESCE(COLLATION_NAME, '<none>')), TRUE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()
		UNION ALL
		SELECT CONCAT_WS(' ', 'index', TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX, COLUMN_NAME, COLLATION, NON_UNIQUE), TRUE FROM information_schema.STATISTICS
			WHERE TABLE_SCHEMA = DATABASE()
		UNION ALL
		SELECT CONCAT_WS(' ', 'foreign key', k.TABLE_NAME, k.COLUMN_NAME, k.REFERENCED_TABLE_NAME, k.REFERENCED_COLUMN_NAME, r.DELETE_RULE, r.UPDATE_RULE), TRUE
			FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
				ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.TABLE_NAME = k.TABLE_NAME AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
			WHERE k.TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME IS NOT NULL
		UNION ALL
		SELECT CONCAT_WS(' ', 'check', CONSTRAINT_NAME, CHECK_CLAUSE), TRUE FROM information_schema.CHECK_CONSTRAINTS
			WHERE CONSTRAINT_SCHEMA = DATABASE()
		UNION ALL
		SELECT CONCAT('migration ', version), TRUE FROM schema_migrations`)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// A migration that is not folded into the snapshot, or folded in differently,
// gives new databases another schema than upgraded ones.
func TestMigratingFrom021GivesTheSnapshotSchema(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t, conn)
	if err := Migrate(t.Context(), appConfig(t)); err != nil {
		t.Fatal(err)
	}
	if got, want := recorded(t, conn), shippedVersions(t); !slices.Equal(got, want) {
		t.Errorf("recorded %v, want %v", got, want)
	}
	// A second start preserves existing data.
	mustExec(t, conn, "INSERT INTO stations (name) VALUES ('keep on restart')")
	if err := Migrate(t.Context(), appConfig(t)); err != nil {
		t.Errorf("second run: %v", err)
	}
	var count int
	if err := conn.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM stations WHERE name = 'keep on restart'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("station after second start: count=%d, err=%v", count, err)
	}
	fresh := schemaSignature(t, conn)

	dropAllTables(t, conn)
	mustExec(t, conn, schemaAt021SQL)
	if got, err := schemaFingerprint(t.Context(), conn); err != nil || !maps.Equal(got, fingerprintAt021()) {
		t.Errorf("schema_021.txt does not match testdata/schema_at_021.sql (%v)", err)
	}
	if _, err := migrate(t.Context(), conn, migrations.Files, applyAll); err != nil {
		t.Fatal(err)
	}
	upgraded := schemaSignature(t, conn)

	for _, line := range slices.Sorted(maps.Keys(fresh)) {
		if !upgraded[line] {
			t.Errorf("only the snapshot has: %s", line)
		}
	}
	for _, line := range slices.Sorted(maps.Keys(upgraded)) {
		if !fresh[line] {
			t.Errorf("only the upgraded database has: %s", line)
		}
	}
}

func TestMigrateLoadsTheSnapshotBesideAnEmptyTrackingTable(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t, conn)
	mustExec(t, conn, "CREATE TABLE schema_migrations (version INT NOT NULL PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)")

	if _, err := migrate(t.Context(), conn, migrations.Files, applyAll); err != nil {
		t.Fatal(err)
	}
	if got, want := recorded(t, conn), shippedVersions(t); !slices.Equal(got, want) {
		t.Errorf("recorded %v, want %v", got, want)
	}
	mustExec(t, conn, "INSERT INTO stations (name) VALUES ('snapshot loaded')")
}

func TestMigrateRefusesAForeignTrackingTable(t *testing.T) {
	shapes := map[string]string{
		"golang-migrate": "CREATE TABLE schema_migrations (version BIGINT NOT NULL PRIMARY KEY, dirty BOOLEAN NOT NULL); INSERT INTO schema_migrations VALUES (21, TRUE)",
		"dbmate":         "CREATE TABLE schema_migrations (version VARCHAR(128) NOT NULL PRIMARY KEY); INSERT INTO schema_migrations VALUES ('20260101000000')",
	}
	for tool, create := range shapes {
		t.Run(tool, func(t *testing.T) {
			conn := openMigrationConn(t)
			mustExec(t, conn, "DROP TABLE schema_migrations; "+create)
			before := schemaSignature(t, conn)

			_, err := migrate(t.Context(), conn, migrations.Files, applyAll)
			refusalOnADatabaseInUse(t, err, "which Babbel did not create")
			if after := schemaSignature(t, conn); !maps.Equal(before, after) {
				t.Error("the refused database changed")
			}
		})
	}
}

func TestMigrateAcceptsLeftoversThatDoNotBlockInserts(t *testing.T) {
	conn := openMigrationConn(t)
	mustExec(t, conn, "DROP TABLE schema_migrations")
	mustExec(t, conn, "ALTER TABLE stories ADD COLUMN idempotency_key VARCHAR(100) NULL")
	mustExec(t, conn, "ALTER TABLE tts_settings ADD COLUMN model VARCHAR(64) NOT NULL DEFAULT 'x'")
	mustExec(t, conn, "ALTER TABLE tts_settings ALTER COLUMN model DROP DEFAULT")
	mustExec(t, conn, "CREATE TABLE other_tool (id INT PRIMARY KEY) CHARACTER SET latin1")
	t.Cleanup(func() { _, _ = conn.ExecContext(context.Background(), "DROP TABLE IF EXISTS other_tool") })

	if _, err := migrate(t.Context(), conn, manualFiles(t), applyAll); err != nil {
		t.Fatalf("migrate() refused leftovers Babbel works with: %v", err)
	}
	if got := recorded(t, conn); len(got) != lastManualVersion {
		t.Errorf("recorded %v, want 001 to 021", got)
	}
}

func TestMigratePlanChangesNothing(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t, conn)

	report, err := CheckMigrations(t.Context(), appConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(report) != 1 || report[0] != "A start would load migrations/001_complete_schema.sql into the empty database" {
		t.Errorf("report = %q, want the snapshot load", report)
	}
	if tables, err := baseTables(t.Context(), conn); err != nil || len(tables) > 0 {
		t.Errorf("tables after a plan = %v (%v), want none", tables, err)
	}

	mustExec(t, conn, schemaAt021SQL)
	files := withExtra(t, fstest.MapFS{"900_drop_audit.sql": {Data: []byte("DROP TABLE audit_events;")}})
	report, err = migrate(t.Context(), conn, files, planOnly)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(report, "A start would apply migrations/900_drop_audit.sql") || !slices.Contains(report, "A start would load migrations/schema_migrations_baseline.sql to record migrations 001 to 021") {
		t.Errorf("report = %q, want the baseline and 900", report)
	}
	if tables, err := baseTables(t.Context(), conn); err != nil || hasTable(tables, "schema_migrations") || !hasTable(tables, "audit_events") {
		t.Errorf("tables after preflight = %v (%v), want audit_events preserved and no schema_migrations", tables, err)
	}
}

func TestMigrateStopsAtTheMigrationTimeout(t *testing.T) {
	other := migrationConn(t)
	if err := lockMigrations(t.Context(), other, time.Second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unlockMigrations(context.Background(), other) })
	// 1ns runs out while connecting, 2s while waiting for the lock.
	for _, timeout := range []time.Duration{time.Nanosecond, 2 * time.Second} {
		cfg := appConfig(t)
		cfg.Database.MigrationTimeout = timeout

		start := time.Now()
		err := Migrate(t.Context(), cfg)
		if want := fmt.Sprintf("did not finish within %s (BABBEL_DB_MIGRATION_TIMEOUT)", timeout); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Migrate() error = %v, want %q", err, want)
		}
		if elapsed := time.Since(start); elapsed > 30*time.Second {
			t.Errorf("Migrate() took %s, want it stopped by the timeout", elapsed)
		}
	}
}
