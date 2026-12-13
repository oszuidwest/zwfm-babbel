package database

import (
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/oszuidwest/zwfm-babbel/migrations"
)

// recordedInsert is the record at the end of a file: a file that recorded
// itself earlier would stay recorded when a later statement fails.
var recordedInsert = regexp.MustCompile(`INTO schema_migrations \(version\) VALUES\s*([^;]*);\s*$`)

// recordedIn returns the versions a file inserts into schema_migrations as its
// last statement.
func recordedIn(t *testing.T, name string) []int {
	t.Helper()
	content, err := fs.ReadFile(migrations.Files, name)
	if err != nil {
		t.Fatal(err)
	}
	match := recordedInsert.FindSubmatch(content)
	if match == nil {
		t.Fatalf("%s does not end by recording its migrations", name)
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

func versionsOf(list []migration) []int {
	var versions []int
	for _, m := range list {
		versions = append(versions, m.version)
	}
	return versions
}

func shippedVersions(t *testing.T) []int {
	t.Helper()
	shipped, err := listMigrations(migrations.Files)
	if err != nil {
		t.Fatal(err)
	}
	return versionsOf(shipped)
}

// A version the snapshot leaves out would run again on a new database, on
// top of the schema the snapshot already holds.
func TestSnapshotRecordsEveryShippedMigration(t *testing.T) {
	if got, want := recordedIn(t, snapshotFile), shippedVersions(t); !slices.Equal(got, want) {
		t.Errorf("%s records %v, want every shipped migration %v", snapshotFile, got, want)
	}
}

func TestBaselineRecordsTheManualMigrations(t *testing.T) {
	want := slices.Sorted(maps.Keys(versionsUpTo(lastManualVersion)))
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
	tests := []struct {
		name    string
		files   fstest.MapFS
		want    []migration
		wantErr string
	}{
		{name: "numbered files in order", files: fstest.MapFS{snapshotFile: {}, "010_drop.sql": {}, "002_add.sql": {}, baselineFile: {}, "README.md": {}}, want: []migration{{1, snapshotFile}, {2, "002_add.sql"}, {10, "010_drop.sql"}}},
		{name: "shared version", files: fstest.MapFS{snapshotFile: {}, "022_a.sql": {}, "022_b.sql": {}}, wantErr: "022_a.sql and 022_b.sql"},
		// A misnamed migration would otherwise never run.
		{name: "unpadded", files: fstest.MapFS{snapshotFile: {}, "9_unpadded.sql": {}}, wantErr: "9_unpadded.sql"},
		{name: "no number", files: fstest.MapFS{snapshotFile: {}, "notes.sql": {}}, wantErr: "notes.sql"},
		{name: "dash", files: fstest.MapFS{snapshotFile: {}, "022-dash.sql": {}}, wantErr: "022-dash.sql"},
		{name: "no snapshot", files: fstest.MapFS{"022_a.sql": {}}, wantErr: snapshotFile},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := listMigrations(tt.files)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("listMigrations() error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("listMigrations() = %v, want %v", got, tt.want)
			}
		})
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
				refusalOnADatabaseInUse(t, err, tt.wantErr)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := versionsOf(pending); !slices.Equal(got, tt.wantPending) {
				t.Errorf("pending = %v, want %v", got, tt.wantPending)
			}
		})
	}
}

// refusalOnADatabaseInUse fails the test unless err refuses the database
// without advising to load the snapshot, which drops every table.
func refusalOnADatabaseInUse(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want one containing %q", err, want)
	}
	if strings.Contains(err.Error(), snapshotFile) {
		t.Errorf("the refusal names the snapshot: %v", err)
	}
}

func TestCheckManualSchema(t *testing.T) {
	const restrict = "stories foreign key (voice_id) references voices (id) on delete RESTRICT"
	tests := []struct {
		name        string
		change      func(fingerprint, notUTF8MB4 map[string]bool)
		wantProblem string
		wantWarning string
	}{
		{name: "at 021", change: func(map[string]bool, map[string]bool) {}},
		{name: "missing column", change: func(fp, _ map[string]bool) { delete(fp, "stories.external_id") }, wantProblem: "it lacks stories.external_id"},
		// A key only counts whole: its columns, target and delete rule.
		{name: "other foreign key", change: func(fp, _ map[string]bool) {
			delete(fp, restrict)
			fp["stories foreign key (voice_id) references voices (id) on delete CASCADE"] = true
		}, wantProblem: "it lacks " + restrict},
		{name: "leftover nullable column", change: func(fp, _ map[string]bool) { fp["stories.idempotency_key"] = true }, wantWarning: "stories.idempotency_key are not in 021"},
		{name: "leftover column of a table Babbel only updates", change: func(fp, _ map[string]bool) { fp["tts_settings.model required"] = true }, wantWarning: "tts_settings.model required are not in 021"},
		{name: "leftover column that blocks inserts", change: func(fp, _ map[string]bool) { fp["bulletin_jobs.target_date required"] = true }, wantProblem: "bulletin_jobs.target_date required are not in 021 and need a value"},
		{name: "latin1", change: func(_, latin map[string]bool) { latin["users"] = true }, wantWarning: "tables users are not utf8mb4"},
		{name: "a table Babbel does not have", change: func(fp, latin map[string]bool) { fp["wp_posts.id required"], latin["wp_posts"] = true, true }},
	}
	contains := func(list []string, want string) bool {
		return slices.ContainsFunc(list, func(p string) bool { return strings.Contains(p, want) })
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fingerprint, notUTF8MB4 := fingerprintAt021(), map[string]bool{}
			tt.change(fingerprint, notUTF8MB4)
			problems, warnings := checkManualSchema(fingerprint, notUTF8MB4)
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
	plan := migrationPlan{baseline: true, warnings: []string{"x is still there"}, run: []migration{{22, "022_a.sql"}}, current: 22}
	want := []string{
		"Accepted, with a warning: x is still there",
		"A start would load migrations/schema_migrations_baseline.sql to record migrations 001 to 021",
		"A start would apply migrations/022_a.sql",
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
	err := migrationPlan{run: []migration{{22, "022_a.sql"}, {23, "023_b.sql"}}}.verify()
	if err == nil || !strings.Contains(err.Error(), "apply migrations/022_a.sql, then apply migrations/023_b.sql") {
		t.Errorf("verify() = %v, want 022 and 023 named in order", err)
	}
}
