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

var recordedVersions = regexp.MustCompile(`(?s)INTO schema_migrations \(version\) VALUES\s*(.*?);`)

// recordedIn returns the versions a file inserts into schema_migrations.
func recordedIn(t *testing.T, name string) []int {
	t.Helper()
	content, err := fs.ReadFile(migrations.Files, name)
	if err != nil {
		t.Fatal(err)
	}
	match := recordedVersions.FindSubmatch(content)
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

func upTo(last int) map[int]bool {
	applied := map[int]bool{}
	for version := 1; version <= last; version++ {
		applied[version] = true
	}
	return applied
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
		{name: "up to date", shipped: shippedUpTo(21), applied: upTo(21)},
		{name: "pending in order", shipped: shippedUpTo(24), applied: upTo(22), wantPending: []int{23, 24}},
		{name: "newer database", shipped: shippedUpTo(22), applied: upTo(23), wantErr: "records migration 023"},
		{name: "manual gap", shipped: shippedUpTo(22), applied: func() map[int]bool { a := upTo(21); delete(a, 5); return a }(), wantErr: "does not record migrations/005_m.sql"},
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
			schema.columns[check.table+"."+check.column] = true
		}
	}
	return schema
}

func TestCheckManualSchema(t *testing.T) {
	tests := []struct {
		name   string
		change func(*schemaFacts)
		want   string
	}{
		{name: "at 021", change: func(*schemaFacts) {}},
		{name: "missing column", change: func(s *schemaFacts) { delete(s.columns, "stories.external_id") }, want: "stories.external_id is missing (migrations/018_story_external_id.sql)"},
		{name: "dropped column back", change: func(s *schemaFacts) { s.columns["stories.idempotency_key"] = true }, want: "stories.idempotency_key still exists (migrations/017_drop_story_idempotency_key.sql)"},
		{name: "dropped table back", change: func(s *schemaFacts) { s.tables["user_sessions"] = true }, want: "user_sessions still exists (migrations/021_drop_user_sessions.sql)"},
		{name: "missing table", change: func(s *schemaFacts) { delete(s.tables, "audit_events") }, want: "audit_events is missing (migrations/013_audit_events.sql)"},
		{name: "latin1", change: func(s *schemaFacts) { s.notUTF8MB4 = map[string]bool{"users": true} }, want: "tables users are not utf8mb4 (migrations/019_utf8mb4_tables.sql)"},
		{name: "cascade", change: func(s *schemaFacts) { s.foreignKeys["stories.voice_id->voices"] = "CASCADE" }, want: "foreign key stories.voice_id->voices does CASCADE on delete instead of refusing it (migrations/020_refuse_delete_with_dependents.sql)"},
		{name: "missing foreign key", change: func(s *schemaFacts) { delete(s.foreignKeys, "station_voices.voice_id->voices") }, want: "foreign key station_voices.voice_id->voices is missing (migrations/020_refuse_delete_with_dependents.sql)"},
		{name: "no action refuses too", change: func(s *schemaFacts) { s.foreignKeys["stories.voice_id->voices"] = "NO ACTION" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			schema := schemaAt021()
			tt.change(&schema)
			problems := checkManualSchema(schema)
			if tt.want == "" {
				if len(problems) > 0 {
					t.Errorf("checkManualSchema() = %v, want none", problems)
				}
				return
			}
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tt.want) }) {
				t.Errorf("checkManualSchema() = %v, want %q", problems, tt.want)
			}
		})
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
