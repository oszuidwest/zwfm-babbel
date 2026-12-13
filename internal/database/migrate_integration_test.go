//go:build integration

package database

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// babbel11SQL is the schema of Babbel 1.1.1, as databases that Babbel 1.1 used
// have it.
//
//go:embed testdata/schema_babbel_1_1.sql
var babbel11SQL string

const testLockWait = time.Second

func migrationConn(t *testing.T) *sql.Conn {
	t.Helper()
	db, err := openMigrationDB(appConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	return connOf(t, db)
}

// setupConn runs several statements at once, for test setup.
func setupConn(t *testing.T) *sql.Conn {
	t.Helper()
	db, err := sql.Open("mysql", mysqlDSN(appConfig(t))+"&multiStatements=true")
	if err != nil {
		t.Fatal(err)
	}
	return connOf(t, db)
}

func connOf(t *testing.T, db *sql.DB) *sql.Conn {
	t.Helper()
	t.Cleanup(func() { _ = db.Close() })
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// openMigrationConn opens one connection like Migrate does, and gives the
// database a new schema afterwards for the tests that follow.
func openMigrationConn(t *testing.T) *sql.Conn {
	t.Helper()
	conn := migrationConn(t)
	t.Cleanup(func() {
		dropAllTables(t)
		if err := Migrate(context.Background(), appConfig(t)); err != nil {
			t.Errorf("restore the schema: %v", err)
		}
	})
	return conn
}

func dropAllTables(t *testing.T) {
	t.Helper()
	conn := setupConn(t)
	tables, err := baseTables(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	statements := []string{"SET FOREIGN_KEY_CHECKS = 0"}
	for _, table := range slices.Sorted(maps.Keys(tables)) {
		statements = append(statements, "DROP TABLE `"+table+"`")
	}
	mustExec(t, conn, strings.Join(append(statements, "SET FOREIGN_KEY_CHECKS = 1"), ";\n"))
}

// loadBabbel11 leaves a database as Babbel 1.1 used it: no schema_migrations.
func loadBabbel11(t *testing.T) {
	t.Helper()
	dropAllTables(t)
	mustExec(t, setupConn(t), babbel11SQL)
}

func mustExec(t *testing.T, conn *sql.Conn, query string) {
	t.Helper()
	if _, err := conn.ExecContext(context.Background(), query); err != nil {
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

func allVersions() []int {
	return append([]int{baseVersion}, versionsOf(migrations)...)
}

func hasTable(t *testing.T, conn *sql.Conn, name string) bool {
	t.Helper()
	tables, err := baseTables(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	_, ok := tables[name]
	return ok
}

func wantError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want one containing %q", err, want)
	}
}

func countStations(t *testing.T, conn *sql.Conn, name string) int {
	t.Helper()
	var count int
	if err := conn.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM stations WHERE name = ?", name).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// An empty schema_migrations table records nothing, like none at all.
func TestMigrateCreatesTheSchemaInAnEmptyDatabase(t *testing.T) {
	for name, ledger := range map[string]string{"no tracking table": "", "empty tracking table": createLedger} {
		t.Run(name, func(t *testing.T) {
			conn := openMigrationConn(t)
			dropAllTables(t)
			if ledger != "" {
				mustExec(t, conn, ledger)
			}
			if err := Migrate(t.Context(), appConfig(t)); err != nil {
				t.Fatal(err)
			}
			if got := recorded(t, conn); !slices.Equal(got, allVersions()) {
				t.Errorf("recorded %v, want %v", got, allVersions())
			}
			// A second start keeps the data.
			mustExec(t, conn, "INSERT INTO stations (name) VALUES ('keep on restart')")
			if err := Migrate(t.Context(), appConfig(t)); err != nil {
				t.Fatal(err)
			}
			if countStations(t, conn, "keep on restart") != 1 {
				t.Error("the second start lost a station")
			}
		})
	}
}

func TestMigrateAdoptsADatabaseOfBabbel11(t *testing.T) {
	for name, ledger := range map[string]string{"no tracking table": "", "empty tracking table": createLedger} {
		t.Run(name, func(t *testing.T) {
			conn := openMigrationConn(t)
			loadBabbel11(t)
			if ledger != "" {
				mustExec(t, conn, ledger)
			}
			mustExec(t, conn, "INSERT INTO stations (name) VALUES ('keep on adoption')")

			if err := Migrate(t.Context(), appConfig(t)); err != nil {
				t.Fatal(err)
			}
			if countStations(t, conn, "keep on adoption") != 1 {
				t.Error("the adoption lost a station")
			}
			if got := recorded(t, conn); !slices.Equal(got, allVersions()) {
				t.Errorf("recorded %v, want %v", got, allVersions())
			}
		})
	}
}

// A refusal records nothing and changes nothing.
func TestMigrateRefusesADatabaseItCannotAdopt(t *testing.T) {
	tests := []struct {
		name string
		// fromEmpty starts from an empty database rather than one of
		// Babbel 1.1.
		fromEmpty bool
		setup     string
		want      string
	}{
		{name: "older than Babbel 1.1", setup: "ALTER TABLE stories DROP INDEX idx_stories_external_id, DROP COLUMN external_id", want: "stories.external_id"},
		// A key counts whole, whatever its name: one on another column
		// protects nothing.
		{name: "a foreign key on another column", setup: "ALTER TABLE stories DROP FOREIGN KEY stories_ibfk_1; ALTER TABLE voices ADD other_id INT UNIQUE; ALTER TABLE stories ADD FOREIGN KEY (voice_id) REFERENCES voices(other_id) ON DELETE RESTRICT",
			want: "stories foreign key (voice_id) references voices (id) on delete RESTRICT"},
		// A database in use is never taken for empty.
		{name: "in use with a table missing", setup: "DROP TABLE audit_events; INSERT INTO stations (name) VALUES ('Test')", want: "audit_events.action required"},
		// MariaDB lists a system-versioned table under its own TABLE_TYPE.
		{name: "one populated system-versioned table", fromEmpty: true, setup: "CREATE TABLE stations (id INT PRIMARY KEY) /*M! WITH SYSTEM VERSIONING */; INSERT INTO stations VALUES (1)", want: "voices.id"},
		{name: "a leftover that blocks inserts", setup: "ALTER TABLE bulletin_jobs ADD COLUMN target_date DATE NOT NULL", want: "bulletin_jobs.target_date required are not in the schema of Babbel 1.1 and need a value"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := openMigrationConn(t)
			if tt.fromEmpty {
				dropAllTables(t)
			} else {
				loadBabbel11(t)
			}
			mustExec(t, setupConn(t), tt.setup)
			before := schemaSignature(t, conn)

			wantError(t, Migrate(t.Context(), appConfig(t)), tt.want)
			if after := schemaSignature(t, conn); !maps.Equal(before, after) {
				t.Error("the refused database changed")
			}
		})
	}
}

func TestMigrateAppliesStepsAndStopsAtAFailure(t *testing.T) {
	conn := openMigrationConn(t)
	next := baseVersion + len(migrations) + 1
	steps := append(slices.Clone(migrations),
		migration{next, []string{"ALTER TABLE stations ADD COLUMN migrate_test INT NULL"}},
		migration{next + 1, []string{"ALTER TABLE stations ADD COLUMN migrate_half INT NULL", "ALTER TABLE no_such_table ADD COLUMN x INT NULL"}},
		migration{next + 2, []string{"ALTER TABLE stations ADD COLUMN migrate_never INT NULL"}},
	)

	_, err := migrate(t.Context(), conn, steps, false, testLockWait)
	wantError(t, err, fmt.Sprintf("migration %d may be half applied", next+1))
	if got := recorded(t, conn); !slices.Contains(got, next) || slices.Contains(got, next+1) || slices.Contains(got, next+2) {
		t.Errorf("recorded %v, want %d and not %d or %d", got, next, next+1, next+2)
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

func TestMigrateRefusesAVersionItDoesNotHave(t *testing.T) {
	conn := openMigrationConn(t)
	mustExec(t, conn, "INSERT INTO schema_migrations (version) VALUES (999)")

	wantError(t, Migrate(t.Context(), appConfig(t)), "records migration 999")
}

func TestMigrateWaitsForAnotherInstance(t *testing.T) {
	conn := openMigrationConn(t)
	other := migrationConn(t)
	if err := lockMigrations(t.Context(), other, testLockWait); err != nil {
		t.Fatal(err)
	}

	_, err := migrate(t.Context(), conn, migrations, false, testLockWait)
	wantError(t, err, "another Babbel instance")

	if err := unlockMigrations(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate(t.Context(), conn, migrations, false, testLockWait); err != nil {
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
			WHERE CONSTRAINT_SCHEMA = DATABASE()`)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// A new install and an upgraded database of Babbel 1.1 must end up with the
// same schema. This also checks that baseSchema and baseFingerprint match the
// schema Babbel 1.1.1 shipped.
func TestNewAndUpgradedDatabasesMatch(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t)
	if err := Migrate(t.Context(), appConfig(t)); err != nil {
		t.Fatal(err)
	}
	fresh := schemaSignature(t, conn)

	loadBabbel11(t)
	if got, err := schemaFingerprint(t.Context(), conn); err != nil || !maps.Equal(got, fingerprintLines(baseFingerprint)) {
		t.Errorf("baseFingerprint does not match testdata/schema_babbel_1_1.sql (%v)", err)
	}
	if err := Migrate(t.Context(), appConfig(t)); err != nil {
		t.Fatal(err)
	}
	upgraded := schemaSignature(t, conn)

	for _, line := range slices.Sorted(maps.Keys(fresh)) {
		if !upgraded[line] {
			t.Errorf("only the new database has: %s", line)
		}
	}
	for _, line := range slices.Sorted(maps.Keys(upgraded)) {
		if !fresh[line] {
			t.Errorf("only the upgraded database has: %s", line)
		}
	}
}

func TestMigrateRefusesAForeignTrackingTable(t *testing.T) {
	shapes := map[string]string{
		"golang-migrate": "CREATE TABLE schema_migrations (version BIGINT NOT NULL PRIMARY KEY, dirty BOOLEAN NOT NULL); INSERT INTO schema_migrations VALUES (1, TRUE)",
		"dbmate":         "CREATE TABLE schema_migrations (version VARCHAR(128) NOT NULL PRIMARY KEY); INSERT INTO schema_migrations VALUES ('20260101000000')",
	}
	for tool, create := range shapes {
		t.Run(tool, func(t *testing.T) {
			conn := openMigrationConn(t)
			mustExec(t, setupConn(t), "DROP TABLE schema_migrations; "+create)
			before := schemaSignature(t, conn)

			wantError(t, Migrate(t.Context(), appConfig(t)), "which Babbel did not create")
			if after := schemaSignature(t, conn); !maps.Equal(before, after) {
				t.Error("the refused database changed")
			}
		})
	}
}

func TestMigrateAcceptsLeftoversThatDoNotBlockInserts(t *testing.T) {
	conn := openMigrationConn(t)
	loadBabbel11(t)
	mustExec(t, setupConn(t), `ALTER TABLE stories ADD COLUMN idempotency_key VARCHAR(100) NULL;
		ALTER TABLE tts_settings ADD COLUMN model VARCHAR(64) NOT NULL DEFAULT 'x';
		ALTER TABLE tts_settings ALTER COLUMN model DROP DEFAULT;
		CREATE TABLE other_tool (id INT PRIMARY KEY) CHARACTER SET latin1`)

	if err := Migrate(t.Context(), appConfig(t)); err != nil {
		t.Fatalf("Migrate() refused leftovers Babbel works with: %v", err)
	}
	if got := recorded(t, conn); !slices.Equal(got, allVersions()) {
		t.Errorf("recorded %v, want %v", got, allVersions())
	}
}

func TestMigratePlanChangesNothing(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t)

	report, err := CheckMigrations(t.Context(), appConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(report, "A start would create the schema in the empty database") {
		t.Errorf("report = %q, want the schema created", report)
	}
	if tables, err := baseTables(t.Context(), conn); err != nil || len(tables) > 0 {
		t.Errorf("tables after a plan = %v (%v), want none", tables, err)
	}

	loadBabbel11(t)
	next := baseVersion + len(migrations) + 1
	steps := append(slices.Clone(migrations), migration{next, []string{"DROP TABLE audit_events"}})
	report, err = migrate(t.Context(), conn, steps, true, testLockWait)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(report, "A start would record that the database has the schema of Babbel 1.1") || !slices.Contains(report, fmt.Sprintf("A start would apply migration %d", next)) {
		t.Errorf("report = %q, want the adoption and migration %d", report, next)
	}
	if hasTable(t, conn, "schema_migrations") || !hasTable(t, conn, "audit_events") {
		t.Error("the plan changed the database")
	}
}

func TestMigrateStopsAtTheMigrationTimeout(t *testing.T) {
	other := migrationConn(t)
	if err := lockMigrations(t.Context(), other, testLockWait); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unlockMigrations(context.Background(), other) })
	// 1ns runs out while connecting, 2s while waiting for the lock.
	for _, timeout := range []time.Duration{time.Nanosecond, 2 * time.Second} {
		cfg := appConfig(t)
		cfg.Database.MigrationTimeout = timeout

		start := time.Now()
		err := Migrate(t.Context(), cfg)
		wantError(t, err, fmt.Sprintf("did not finish within %s (BABBEL_DB_MIGRATION_TIMEOUT)", timeout))
		if elapsed := time.Since(start); elapsed > 30*time.Second {
			t.Errorf("Migrate() took %s, want it stopped by the timeout", elapsed)
		}
	}
}
