package database

import (
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/oszuidwest/zwfm-babbel/migrations"
)

var recordedInsert = regexp.MustCompile(`(?s)INTO schema_migrations \(version\) VALUES\s*(.*?);`)

// recordedIn returns the versions a file inserts into schema_migrations.
func recordedIn(t *testing.T, name string) []int {
	t.Helper()
	content, err := fs.ReadFile(migrations.Files, name)
	if err != nil {
		t.Fatal(err)
	}
	match := recordedInsert.FindSubmatch(content)
	if match == nil {
		t.Fatalf("%s records no migrations", name)
	}
	var versions []int
	for value := range strings.SplitSeq(string(match[1]), ",") {
		version, err := strconv.Atoi(strings.Trim(strings.TrimSpace(value), "()"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		versions = append(versions, version)
	}
	return versions
}

func shippedVersions(t *testing.T) []int {
	t.Helper()
	shipped, err := listMigrations(migrations.Files)
	if err != nil {
		t.Fatal(err)
	}
	versions := make([]int, len(shipped))
	for i, m := range shipped {
		versions[i] = m.version
	}
	return versions
}

// A version the snapshot leaves out would run again on a new database, on
// top of the schema the snapshot already holds.
func TestSnapshotRecordsEveryShippedMigration(t *testing.T) {
	if got, want := recordedIn(t, snapshotFile), shippedVersions(t); !slices.Equal(got, want) {
		t.Errorf("%s records %v, want every shipped migration %v", snapshotFile, got, want)
	}
}

func TestBaselineRecordsTheManualMigrations(t *testing.T) {
	var want []int
	for version := 1; version <= lastManualVersion; version++ {
		want = append(want, version)
	}
	if got := recordedIn(t, baselineFile); !slices.Equal(got, want) {
		t.Errorf("%s records %v, want %v", baselineFile, got, want)
	}
}

// Someone who keeps migrating by hand records a migration by loading it.
func TestLaterMigrationsRecordThemselves(t *testing.T) {
	shipped, err := listMigrations(migrations.Files)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range shipped {
		if m.version <= lastManualVersion {
			continue
		}
		if got := recordedIn(t, m.name); !slices.Equal(got, []int{m.version}) {
			t.Errorf("%s records %v, want only its own version %d", m.name, got, m.version)
		}
	}
}

func TestListMigrations(t *testing.T) {
	files := fstest.MapFS{
		snapshotFile:   {},
		"002_add.sql":  {},
		"010_drop.sql": {},
		baselineFile:   {},
		"README.md":    {},
	}
	got, err := listMigrations(files)
	if err != nil {
		t.Fatal(err)
	}
	want := []migration{{1, snapshotFile}, {2, "002_add.sql"}, {10, "010_drop.sql"}}
	if !slices.Equal(got, want) {
		t.Errorf("listMigrations() = %v, want %v", got, want)
	}
}

func TestListMigrationsRefusesASharedVersion(t *testing.T) {
	files := fstest.MapFS{snapshotFile: {}, "022_a.sql": {}, "022_b.sql": {}}
	if _, err := listMigrations(files); err == nil || !strings.Contains(err.Error(), "022_a.sql and 022_b.sql") {
		t.Errorf("listMigrations() error = %v, want one naming both files", err)
	}
}

// A misnamed migration would otherwise never run.
func TestListMigrationsRefusesAMisnamedFile(t *testing.T) {
	for _, name := range []string{"9_unpadded.sql", "notes.sql", "022-dash.sql"} {
		files := fstest.MapFS{snapshotFile: {}, name: {}}
		if _, err := listMigrations(files); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("listMigrations() with %s: error = %v, want one naming it", name, err)
		}
	}
}

func TestListMigrationsNeedsTheSnapshot(t *testing.T) {
	if _, err := listMigrations(fstest.MapFS{"022_a.sql": {}}); err == nil {
		t.Error("listMigrations() accepted migrations without the snapshot")
	}
}

func shippedUpTo(last int) []migration {
	var list []migration
	for version := 1; version <= last; version++ {
		list = append(list, migration{version, fmt.Sprintf("%03d_m.sql", version)})
	}
	return list
}

func TestPlanMigrations(t *testing.T) {
	tests := []struct {
		name        string
		shipped     []migration
		applied     map[int]bool
		wantPending []int
		wantErr     string
	}{
		{name: "up to date", shipped: shippedUpTo(21), applied: versionsUpTo(21)},
		{name: "pending in order", shipped: shippedUpTo(24), applied: versionsUpTo(22), wantPending: []int{23, 24}},
		{name: "newer database", shipped: shippedUpTo(22), applied: versionsUpTo(23), wantErr: "records migration 023"},
		{name: "manual gap", shipped: shippedUpTo(22), applied: func() map[int]bool { a := versionsUpTo(21); delete(a, 5); return a }(), wantErr: "does not record migrations/005_m.sql"},
		{name: "no snapshot record", shipped: shippedUpTo(22), applied: func() map[int]bool { a := versionsUpTo(21); delete(a, 1); return a }(), wantErr: "does not record version 001"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pending, err := planMigrations(tt.shipped, tt.applied)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("planMigrations() error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []int
			for _, m := range pending {
				got = append(got, m.version)
			}
			if !slices.Equal(got, tt.wantPending) {
				t.Errorf("pending = %v, want %v", got, tt.wantPending)
			}
		})
	}
}

// schemaAt021 is a database migrated by hand up to 021.
func schemaAt021() schemaFacts {
	schema := schemaFacts{tables: map[string]bool{}, columns: map[string]bool{}, foreignKeys: map[string]string{}}
	for _, key := range refusingForeignKeys {
		schema.foreignKeys[key] = "RESTRICT"
	}
	for _, check := range manualSchemaChecks {
		if check.absent {
			continue
		}
		schema.tables[check.table] = true
		if check.column != "" {
			schema.columns[check.table+"."+check.column] = false
		}
	}
	return schema
}

func TestCheckManualSchema(t *testing.T) {
	tests := []struct {
		name        string
		change      func(*schemaFacts)
		wantProblem string
		wantWarning string
	}{
		{name: "at 021", change: func(*schemaFacts) {}},
		{name: "missing column", change: func(s *schemaFacts) { delete(s.columns, "stories.external_id") }, wantProblem: "stories.external_id is missing (migrations/018_story_external_id.sql)"},
		{name: "missing table", change: func(s *schemaFacts) { delete(s.tables, "audit_events") }, wantProblem: "audit_events is missing (migrations/013_audit_events.sql)"},
		{name: "missing base table", change: func(s *schemaFacts) { delete(s.tables, "stations") }, wantProblem: "table stations is missing"},
		{name: "leftover nullable column", change: func(s *schemaFacts) { s.columns["stories.idempotency_key"] = false }, wantWarning: "stories.idempotency_key is still there; migrations/017_drop_story_idempotency_key.sql removes it"},
		{name: "leftover column of a table Babbel only updates", change: func(s *schemaFacts) { s.columns["tts_settings.model"] = true }, wantWarning: "tts_settings.model is still there"},
		{name: "leftover column that blocks inserts", change: func(s *schemaFacts) { s.columns["bulletin_jobs.target_date"] = true }, wantProblem: "bulletin_jobs.target_date is still there and needs a value Babbel does not give on insert (migrations/012_drop_bulletin_job_target_date.sql removes it)"},
		{name: "leftover table", change: func(s *schemaFacts) { s.tables["user_sessions"] = true }, wantWarning: "user_sessions is still there; migrations/021_drop_user_sessions.sql removes it"},
		{name: "latin1", change: func(s *schemaFacts) { s.notUTF8MB4 = map[string]bool{"users": true} }, wantWarning: "tables users are not utf8mb4"},
		{name: "cascade", change: func(s *schemaFacts) { s.foreignKeys["stories.voice_id->voices"] = "CASCADE" }, wantProblem: "foreign key stories.voice_id->voices does CASCADE on delete instead of refusing it (migrations/020_refuse_delete_with_dependents.sql)"},
		{name: "missing foreign key", change: func(s *schemaFacts) { delete(s.foreignKeys, "station_voices.voice_id->voices") }, wantProblem: "foreign key station_voices.voice_id->voices is missing (migrations/020_refuse_delete_with_dependents.sql)"},
		{name: "no action refuses too", change: func(s *schemaFacts) { s.foreignKeys["stories.voice_id->voices"] = "NO ACTION" }},
	}
	contains := func(list []string, want string) bool {
		return slices.ContainsFunc(list, func(p string) bool { return strings.Contains(p, want) })
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			schema := schemaAt021()
			tt.change(&schema)
			problems, warnings := checkManualSchema(schema)
			switch {
			case tt.wantProblem != "" && !contains(problems, tt.wantProblem):
				t.Errorf("problems = %v, want %q", problems, tt.wantProblem)
			case tt.wantProblem == "" && len(problems) > 0:
				t.Errorf("problems = %v, want none", problems)
			case tt.wantWarning != "" && !contains(warnings, tt.wantWarning):
				t.Errorf("warnings = %v, want %q", warnings, tt.wantWarning)
			case tt.wantWarning == "" && tt.wantProblem == "" && len(warnings) > 0:
				t.Errorf("warnings = %v, want none", warnings)
			}
			// A database in use must never be told to load the snapshot.
			for _, message := range append(problems, warnings...) {
				if strings.Contains(message, snapshotFile) {
					t.Errorf("message names the snapshot: %s", message)
				}
			}
		})
	}
}

func TestMigrationPlanDescribe(t *testing.T) {
	plan := migrationPlan{baseline: true, warnings: []string{"x is still there"}, present: []migration{{22, "022_a.sql"}}, run: []migration{{23, "023_b.sql"}}, current: 23}
	want := []string{
		"Would record migrations 001 to 021 as applied (migrations/schema_migrations_baseline.sql)",
		"Accepted, with a warning: x is still there",
		"Would record migrations/022_a.sql, which the database already has",
		"Would apply migrations/023_b.sql",
	}
	if got := plan.describe(); !slices.Equal(got, want) {
		t.Errorf("describe() = %q, want %q", got, want)
	}
	if got := (migrationPlan{current: 21}).describe(); !slices.Equal(got, []string{"The database is up to date at migration 021"}) {
		t.Errorf("describe() of an up to date plan = %q", got)
	}
}

func TestMigrationPlanVerify(t *testing.T) {
	if err := (migrationPlan{current: 22}).verify(); err != nil {
		t.Errorf("verify() of an up to date plan = %v", err)
	}
	err := migrationPlan{present: []migration{{22, "022_a.sql"}}, run: []migration{{23, "023_b.sql"}}}.verify()
	if err == nil || !strings.Contains(err.Error(), "has migrations/022_a.sql but does not record it: record each with INSERT INTO schema_migrations") ||
		!strings.Contains(err.Error(), "lacks migrations/023_b.sql") {
		t.Errorf("verify() = %v, want 022 to be recorded and 023 applied", err)
	}
}

func TestMissingTables(t *testing.T) {
	schema := schemaAt021()
	if missingTables(schema) {
		t.Error("missingTables() = true for a schema at 021")
	}
	delete(schema.tables, "bulletin_jobs")
	if !missingTables(schema) {
		t.Error("missingTables() = false without bulletin_jobs")
	}
}

func TestPresenceProbe(t *testing.T) {
	schema := schemaAt021()
	column := presenceProbe{table: "stories", column: "external_id"}
	table := presenceProbe{table: "audit_events"}
	if !column.presentIn(schema) || !table.presentIn(schema) {
		t.Error("presentIn() = false for a present column or table")
	}
	if (presenceProbe{table: "station_voices", column: "no_such_column"}).presentIn(schema) {
		t.Error("presentIn() = true for a missing column")
	}
}
