//go:build integration

package database

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/migrations"
)

var applyAll = migrateOptions{apply: true, lockWait: time.Second}

// openMigrationConn opens one connection like Migrate does, and puts the
// database back to the snapshot afterwards for the tests that follow.
func openMigrationConn(t *testing.T) *sql.Conn {
	t.Helper()
	cfg, err := mysql.ParseDSN(testutil.IntegrationDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg.MultiStatements = true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// t.Context() is already canceled when cleanup runs.
		if err := execFile(context.Background(), conn, migrations.Files, snapshotFile); err != nil {
			t.Errorf("restore snapshot: %v", err)
		}
		_ = conn.Close()
		_ = db.Close()
	})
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

func TestMigrateLoadsTheSnapshotIntoAnEmptyDatabase(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t, conn)

	if err := migrate(t.Context(), conn, migrations.Files, applyAll); err != nil {
		t.Fatal(err)
	}
	if got, want := recorded(t, conn), shippedVersions(t); !slices.Equal(got, want) {
		t.Errorf("recorded %v, want %v", got, want)
	}
	// A second start has nothing to do.
	if err := migrate(t.Context(), conn, migrations.Files, applyAll); err != nil {
		t.Errorf("second run: %v", err)
	}
}

// A migration folded into the snapshot must not run again on a new database,
// even when the snapshot's own list leaves it out.
func TestMigrateRecordsEveryShippedMigrationOnAnEmptyDatabase(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t, conn)
	files := withExtra(t, fstest.MapFS{
		"900_folded.sql": {Data: []byte("ALTER TABLE no_such_table ADD COLUMN x INT NULL;")},
	})

	if err := migrate(t.Context(), conn, files, applyAll); err != nil {
		t.Fatalf("migrate() ran a migration the snapshot contains: %v", err)
	}
	if !slices.Contains(recorded(t, conn), 900) {
		t.Errorf("recorded %v, want 900 among them", recorded(t, conn))
	}
}

func TestMigrateRefusesAnEmptyDatabaseWithoutApply(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t, conn)

	err := migrate(t.Context(), conn, migrations.Files, migrateOptions{lockWait: time.Second})
	if err == nil || !strings.Contains(err.Error(), "the database is empty") {
		t.Fatalf("migrate() error = %v, want the empty database refused", err)
	}
	if tables, err := baseTables(t.Context(), conn); err != nil || len(tables) > 0 {
		t.Errorf("tables after a check-only run = %v (%v), want none", tables, err)
	}
}

// A database loaded from the snapshot or migrated by hand before Babbel
// tracked its migrations.
// manualFiles returns the shipped files up to 021 plus extra ones. A test that
// starts from the current snapshot without schema_migrations uses it, because
// that snapshot may already hold migrations after 021.
func manualFiles(t *testing.T, extra fstest.MapFS) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{}
	for name, file := range withExtra(t, nil) {
		if m := migrationFileName.FindStringSubmatch(name); m == nil || m[1] <= fmt.Sprintf("%03d", lastManualVersion) {
			files[name] = file
		}
	}
	maps.Copy(files, extra)
	return files
}

func TestMigrateBaselinesADatabaseMigratedByHand(t *testing.T) {
	conn := openMigrationConn(t)
	mustExec(t, conn, "DROP TABLE schema_migrations")
	files := manualFiles(t, nil)

	if err := migrate(t.Context(), conn, files, applyAll); err != nil {
		t.Fatal(err)
	}
	if got, want := recorded(t, conn), slices.Sorted(maps.Keys(upTo(lastManualVersion))); !slices.Equal(got, want) {
		t.Errorf("recorded %v, want %v", got, want)
	}
}

func TestMigrateRefusesADatabaseBehind021(t *testing.T) {
	conn := openMigrationConn(t)
	mustExec(t, conn, "DROP TABLE schema_migrations")
	mustExec(t, conn, "ALTER TABLE stories DROP INDEX idx_stories_external_id, DROP COLUMN external_id")

	err := migrate(t.Context(), conn, migrations.Files, applyAll)
	if err == nil || !strings.Contains(err.Error(), "migrations/018_story_external_id.sql") {
		t.Fatalf("migrate() error = %v, want one naming 018", err)
	}
	tables, err := baseTables(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	if tables["schema_migrations"] {
		t.Error("a refused database got schema_migrations")
	}
}

func TestMigrateAppliesPendingMigrationsAndStopsAtAFailure(t *testing.T) {
	conn := openMigrationConn(t)
	files := withExtra(t, fstest.MapFS{
		"900_add_column.sql": {Data: []byte("ALTER TABLE stations ADD COLUMN migrate_test INT NULL;\nINSERT INTO schema_migrations (version) VALUES (900);")},
		"901_broken.sql":     {Data: []byte("ALTER TABLE no_such_table ADD COLUMN x INT NULL;")},
		"902_never.sql":      {Data: []byte("ALTER TABLE stations ADD COLUMN migrate_never INT NULL;")},
	})

	err := migrate(t.Context(), conn, files, applyAll)
	if err == nil || !strings.Contains(err.Error(), "migrations/901_broken.sql") {
		t.Fatalf("migrate() error = %v, want one naming 901", err)
	}
	got := recorded(t, conn)
	if !slices.Contains(got, 900) || slices.Contains(got, 901) || slices.Contains(got, 902) {
		t.Errorf("recorded %v, want 900 and not 901 or 902", got)
	}
	columns, err := queryStrings(t.Context(), conn, `SELECT COLUMN_NAME FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'stations'`)
	if err != nil {
		t.Fatal(err)
	}
	if !columns["migrate_test"] || columns["migrate_never"] {
		t.Errorf("stations columns = %v, want migrate_test and not migrate_never", columns)
	}
}

func TestMigrateWithoutApplyNamesTheMissingMigrations(t *testing.T) {
	conn := openMigrationConn(t)
	files := withExtra(t, fstest.MapFS{
		"900_add_column.sql": {Data: []byte("ALTER TABLE stations ADD COLUMN migrate_test INT NULL;")},
	})

	err := migrate(t.Context(), conn, files, migrateOptions{lockWait: time.Second})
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

	if err := migrate(t.Context(), conn, migrations.Files, applyAll); err == nil || !strings.Contains(err.Error(), "records migration 999") {
		t.Fatalf("migrate() error = %v, want one naming 999", err)
	}
}

func TestMigrateWaitsForAnotherInstance(t *testing.T) {
	conn := openMigrationConn(t)
	other := openMigrationConn(t)
	if err := lockMigrations(t.Context(), other, time.Second); err != nil {
		t.Fatal(err)
	}

	err := migrate(t.Context(), conn, migrations.Files, applyAll)
	if err == nil || !strings.Contains(err.Error(), "another Babbel instance") {
		t.Fatalf("migrate() error = %v, want the lock refused", err)
	}

	if err := unlockMigrations(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if err := migrate(t.Context(), conn, migrations.Files, applyAll); err != nil {
		t.Errorf("migrate() after the other released the lock: %v", err)
	}
}

// 020 is only in place when all three keys exist, whatever their names.
func TestMigrateRefusesADatabaseWithoutA020ForeignKey(t *testing.T) {
	conn := openMigrationConn(t)
	mustExec(t, conn, "DROP TABLE schema_migrations")
	var name string
	err := conn.QueryRowContext(t.Context(), `SELECT CONSTRAINT_NAME FROM information_schema.KEY_COLUMN_USAGE
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'stories' AND COLUMN_NAME = 'voice_id' AND REFERENCED_TABLE_NAME = 'voices'`).Scan(&name)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, conn, "ALTER TABLE stories DROP FOREIGN KEY `"+name+"`")

	err = migrate(t.Context(), conn, manualFiles(t, nil), applyAll)
	if err == nil || !strings.Contains(err.Error(), "foreign key stories.voice_id->voices is missing") {
		t.Fatalf("migrate() error = %v, want the missing key named", err)
	}
}

func TestMigrateRecognisesAnInterruptedFirstStart(t *testing.T) {
	conn := openMigrationConn(t)
	mustExec(t, conn, "DROP TABLE schema_migrations, audit_events, bulletin_jobs")

	err := migrate(t.Context(), conn, manualFiles(t, nil), applyAll)
	if err == nil || !strings.Contains(err.Error(), "a first start that stopped") {
		t.Fatalf("migrate() error = %v, want an interrupted first start recognised", err)
	}

	// With a station, the database is in use, so the tables are not dropped.
	mustExec(t, conn, "INSERT INTO stations (name) VALUES ('Test')")
	err = migrate(t.Context(), conn, manualFiles(t, nil), applyAll)
	if err == nil || strings.Contains(err.Error(), "a first start that stopped") || !strings.Contains(err.Error(), "migrations/013_audit_events.sql") {
		t.Fatalf("migrate() error = %v, want the missing migrations named", err)
	}
}

// A migration that shipped before Babbel applied its own may already be in a
// database that does not record its migrations; it must not run twice.
func TestMigrateBaselineRecordsAMigrationTheDatabaseAlreadyHas(t *testing.T) {
	conn := openMigrationConn(t)
	mustExec(t, conn, "DROP TABLE schema_migrations")
	mustExec(t, conn, "ALTER TABLE stations ADD COLUMN migrate_probe INT NULL")
	presentBeforeTracking[900] = presenceProbe{table: "stations", column: "migrate_probe"}
	t.Cleanup(func() { delete(presentBeforeTracking, 900) })
	files := manualFiles(t, fstest.MapFS{
		"900_add_probe.sql": {Data: []byte("ALTER TABLE stations ADD COLUMN migrate_probe INT NULL;")},
		"901_add_other.sql": {Data: []byte("ALTER TABLE stations ADD COLUMN migrate_other INT NULL;")},
	})

	if err := migrate(t.Context(), conn, files, applyAll); err != nil {
		t.Fatalf("migrate() ran a migration the database already has: %v", err)
	}
	if got := recorded(t, conn); !slices.Contains(got, 900) || !slices.Contains(got, 901) {
		t.Errorf("recorded %v, want 900 and 901", got)
	}
}

// schemaSignature describes the tables, columns, indexes, foreign keys and
// checks of the database, independent of the order they were created in.
func schemaSignature(t *testing.T, conn *sql.Conn) []string {
	t.Helper()
	queries := []string{
		`SELECT CONCAT_WS(' ', 'table', TABLE_NAME, TABLE_COLLATION) FROM information_schema.TABLES
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'`,
		`SELECT CONCAT_WS(' ', 'column', TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, '<none>'), EXTRA,
			COALESCE(COLLATION_NAME, '<none>')) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()`,
		`SELECT CONCAT_WS(' ', 'index', TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX, COLUMN_NAME, NON_UNIQUE) FROM information_schema.STATISTICS
			WHERE TABLE_SCHEMA = DATABASE()`,
		`SELECT CONCAT_WS(' ', 'foreign key', k.TABLE_NAME, k.COLUMN_NAME, k.REFERENCED_TABLE_NAME, k.REFERENCED_COLUMN_NAME, r.DELETE_RULE, r.UPDATE_RULE)
			FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
				ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.TABLE_NAME = k.TABLE_NAME AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
			WHERE k.TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME IS NOT NULL`,
		`SELECT CONCAT_WS(' ', 'check', CONSTRAINT_NAME, CHECK_CLAUSE) FROM information_schema.CHECK_CONSTRAINTS
			WHERE CONSTRAINT_SCHEMA = DATABASE()`,
		`SELECT CONCAT('migration ', version) FROM schema_migrations`,
	}
	var signature []string
	for _, query := range queries {
		rows, err := queryStrings(t.Context(), conn, query)
		if err != nil {
			t.Fatal(err)
		}
		signature = append(signature, slices.Collect(maps.Keys(rows))...)
	}
	slices.Sort(signature)
	return signature
}

// A migration that is not folded into the snapshot, or folded in differently,
// gives new databases another schema than upgraded ones.
func TestMigratingFrom021GivesTheSnapshotSchema(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t, conn)
	if err := migrate(t.Context(), conn, migrations.Files, applyAll); err != nil {
		t.Fatal(err)
	}
	fresh := schemaSignature(t, conn)

	dropAllTables(t, conn)
	old, err := os.ReadFile("testdata/schema_at_021.sql")
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, conn, string(old))
	if err := migrate(t.Context(), conn, migrations.Files, applyAll); err != nil {
		t.Fatal(err)
	}
	upgraded := schemaSignature(t, conn)

	for _, line := range fresh {
		if !slices.Contains(upgraded, line) {
			t.Errorf("only the snapshot has: %s", line)
		}
	}
	for _, line := range upgraded {
		if !slices.Contains(fresh, line) {
			t.Errorf("only the upgraded database has: %s", line)
		}
	}
}
