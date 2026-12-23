//go:build integration

package database

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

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
	tables, err := databaseTables(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	statements := []string{"SET FOREIGN_KEY_CHECKS = 0"}
	for _, table := range slices.Sorted(maps.Keys(tables)) {
		statements = append(statements, "DROP TABLE `"+table+"`")
	}
	mustExec(t, conn, strings.Join(append(statements, "SET FOREIGN_KEY_CHECKS = 1"), ";\n"))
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

func hasTable(t *testing.T, conn *sql.Conn, name string) bool {
	t.Helper()
	tables, err := databaseTables(t.Context(), conn)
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
			if got := recorded(t, conn); !slices.Equal(got, versionsOf(migrations)) {
				t.Errorf("recorded %v, want %v", got, versionsOf(migrations))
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

// Migration 4 moves the audio of every story, deleted ones too, to a
// recording by the story's voice.
func TestMigrateMovesStoryAudioToRecordings(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t)
	if _, err := migrate(t.Context(), conn, migrations[:3], nil, false, testLockWait); err != nil {
		t.Fatal(err)
	}
	mustExec(t, setupConn(t), `INSERT INTO voices (id, name) VALUES (1, 'Anna'), (2, 'Bram');
		INSERT INTO stories (id, title, text, start_date, end_date, voice_id, audio_file, duration_seconds, deleted_at) VALUES
			(1, 'Recorded', '', '2026-01-01', '2026-01-01', 1, 'story_1.wav', 12.5, NULL),
			(2, 'Deleted', '', '2026-01-01', '2026-01-01', 2, 'story_2.wav', NULL, '2026-01-02'),
			(3, 'Not recorded', '', '2026-01-01', '2026-01-01', 1, '', 0, NULL),
			(4, 'NULL audio', '', '2026-01-01', '2026-01-01', 1, NULL, 0, NULL),
			(5, 'No voice', '', '2026-01-01', '2026-01-01', NULL, 'story_5.wav', 3, NULL)`)

	if _, err := migrate(t.Context(), conn, migrations[:4], nil, false, testLockWait); err != nil {
		t.Fatal(err)
	}
	got, err := querySet[string](t.Context(), conn,
		"SELECT CONCAT_WS(' ', story_id, voice_id, audio_file, COALESCE(duration_seconds, 'NULL')) FROM story_recordings")
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{"1 1 story_1.wav 12.50": true, "2 2 story_2.wav NULL": true}; !maps.Equal(got, want) {
		t.Fatalf("recordings = %v, want %v", got, want)
	}
	checkLegacyColumns(t, conn, false, "stories", "audio_file", "duration_seconds")
}

// A refusal records nothing and changes nothing.
func TestMigrateRefuses(t *testing.T) {
	tests := []struct {
		name string
		// fromEmpty starts from an empty database rather than an up to date
		// one.
		fromEmpty bool
		setup     string
		want      string
	}{
		// Babbel 1.1 recorded no migrations.
		{name: "no tracking table", setup: "DROP TABLE schema_migrations", want: "records no migrations"},
		{name: "an empty tracking table", setup: "DELETE FROM schema_migrations", want: "records no migrations"},
		// MariaDB lists a system-versioned table under its own TABLE_TYPE.
		{name: "one populated system-versioned table", fromEmpty: true, setup: "CREATE TABLE stations (id INT PRIMARY KEY) /*M! WITH SYSTEM VERSIONING */; INSERT INTO stations VALUES (1)", want: "records no migrations"},
		{name: "a version it does not have", setup: "INSERT INTO schema_migrations (version) VALUES (999)", want: "records migration 999"},
		{name: "the table of golang-migrate", setup: "DROP TABLE schema_migrations; CREATE TABLE schema_migrations (version BIGINT NOT NULL PRIMARY KEY, dirty BOOLEAN NOT NULL); INSERT INTO schema_migrations VALUES (1, TRUE)", want: "which Babbel did not create"},
		{name: "the table of dbmate", setup: "DROP TABLE schema_migrations; CREATE TABLE schema_migrations (version VARCHAR(128) NOT NULL PRIMARY KEY); INSERT INTO schema_migrations VALUES ('20260101000000')", want: "which Babbel did not create"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := openMigrationConn(t)
			if tt.fromEmpty {
				dropAllTables(t)
			} else if err := Migrate(t.Context(), appConfig(t)); err != nil {
				t.Fatal(err)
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
	next := len(migrations) + 1
	steps := append(slices.Clone(migrations),
		migration{next, []string{"ALTER TABLE stations ADD COLUMN migrate_test INT NULL"}},
		migration{next + 1, []string{"ALTER TABLE stations ADD COLUMN migrate_half INT NULL", "ALTER TABLE no_such_table ADD COLUMN x INT NULL"}},
		migration{next + 2, []string{"ALTER TABLE stations ADD COLUMN migrate_never INT NULL"}},
	)

	_, err := migrate(t.Context(), conn, steps, nil, false, testLockWait)
	wantError(t, err, fmt.Sprintf("apply migration %d", next+1))
	if got := recorded(t, conn); !slices.Contains(got, next) || !slices.Contains(got, -(next+1)) || slices.Contains(got, next+1) || slices.Contains(got, next+2) {
		t.Errorf("recorded %v, want %d and %d, not %d or %d", got, next, -(next + 1), next+1, next+2)
	}
	// The next start does not run the half step again.
	_, err = migrate(t.Context(), conn, steps, nil, false, testLockWait)
	wantError(t, err, fmt.Sprintf("migration %d started and did not finish", next+1))
	columns, err := querySet[string](t.Context(), conn, `SELECT COLUMN_NAME FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'stations'`)
	if err != nil {
		t.Fatal(err)
	}
	if !columns["migrate_test"] || !columns["migrate_half"] || columns["migrate_never"] {
		t.Errorf("stations columns = %v, want migrate_test and migrate_half, not migrate_never", columns)
	}
}

func TestMigrateWaitsForAnotherInstance(t *testing.T) {
	conn := openMigrationConn(t)
	other := migrationConn(t)
	if err := lockMigrations(t.Context(), other, testLockWait); err != nil {
		t.Fatal(err)
	}

	_, err := migrate(t.Context(), conn, migrations, nil, false, testLockWait)
	wantError(t, err, "another Babbel instance")

	if err := unlockMigrations(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate(t.Context(), conn, migrations, nil, false, testLockWait); err != nil {
		t.Errorf("migrate() after the other released the lock: %v", err)
	}
}

// schemaSignature is SHOW CREATE TABLE of every table.
func schemaSignature(t *testing.T, conn *sql.Conn) map[string]bool {
	t.Helper()
	tables, err := databaseTables(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	signature := map[string]bool{}
	for table := range tables {
		var name, create string
		if err := conn.QueryRowContext(t.Context(), "SHOW CREATE TABLE `"+table+"`").Scan(&name, &create); err != nil {
			t.Fatal(err)
		}
		signature[create] = true
	}
	return signature
}

func TestMigratePlanChangesNothing(t *testing.T) {
	conn := openMigrationConn(t)
	next := len(migrations) + 1
	steps := append(slices.Clone(migrations), migration{next, []string{"DROP TABLE audit_events"}})
	report, err := migrate(t.Context(), conn, steps, nil, true, testLockWait)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{fmt.Sprintf("A start would apply migration %d", next)}; !slices.Equal(report, want) {
		t.Errorf("report = %q, want %q", report, want)
	}
	if !hasTable(t, conn, "audit_events") {
		t.Error("the plan changed the database")
	}

	dropAllTables(t)
	report, err = CheckMigrations(t.Context(), appConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(report, "A start would apply migration 1") {
		t.Errorf("report = %q, want migration 1", report)
	}
	if tables, err := databaseTables(t.Context(), conn); err != nil || len(tables) > 0 {
		t.Errorf("tables after a plan = %v (%v), want none", tables, err)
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
		wantError(t, err, fmt.Sprintf("did not finish within %s", timeout))
		if elapsed := time.Since(start); elapsed > 30*time.Second {
			t.Errorf("Migrate() took %s, want it stopped by the timeout", elapsed)
		}
	}
}
