package database

import (
	"slices"
	"strings"
	"testing"
)

func versionsOf(list []migration) []int {
	var versions []int
	for _, m := range list {
		versions = append(versions, m.version)
	}
	return versions
}

// Versions follow on from the base schema without a gap or a repeat, so a
// step that is added in the wrong place fails here rather than in production.
func TestMigrationsFollowOn(t *testing.T) {
	for i, step := range migrations {
		if want := baseVersion + 1 + i; step.version != want {
			t.Errorf("migrations[%d] has version %d, want %d", i, step.version, want)
		}
		if len(step.statements) == 0 {
			t.Errorf("migration %d has no statements", step.version)
		}
	}
}

func TestPendingMigrations(t *testing.T) {
	steps := []migration{{2, []string{"a"}}, {3, []string{"b"}}, {4, []string{"c"}}}
	tests := []struct {
		name        string
		applied     map[int]bool
		wantPending []int
		wantErr     string
	}{
		{name: "up to date", applied: map[int]bool{1: true, 2: true, 3: true, 4: true}},
		{name: "pending in order", applied: map[int]bool{1: true, 2: true}, wantPending: []int{3, 4}},
		{name: "newer database", applied: map[int]bool{1: true, 5: true}, wantErr: "records migration 5"},
		{name: "no base record", applied: map[int]bool{2: true}, wantErr: "does not record version 1"},
		// A step runs at most once, also when it stopped halfway.
		{name: "stopped halfway", applied: map[int]bool{1: true, 2: true, -3: true}, wantErr: "migration 3 started and did not finish"},
		{name: "gap", applied: map[int]bool{1: true, 3: true}, wantErr: "records migration 3 but not 2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pending, err := pendingMigrations(steps, tt.applied)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
				}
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

func TestCheckAdoption(t *testing.T) {
	const restrict = "stories foreign key (voice_id) references voices (id) on delete RESTRICT"
	tests := []struct {
		name        string
		change      func(fingerprint, notUTF8MB4 map[string]bool)
		wantProblem string
		wantWarning string
	}{
		{name: "the base schema", change: func(map[string]bool, map[string]bool) {}},
		{name: "missing column", change: func(fp, _ map[string]bool) { delete(fp, "stories.external_id") }, wantProblem: "it lacks stories.external_id"},
		// A key only counts whole: its columns, target and delete rule.
		{name: "other foreign key", change: func(fp, _ map[string]bool) {
			delete(fp, restrict)
			fp["stories foreign key (voice_id) references voices (id) on delete CASCADE"] = true
		}, wantProblem: "it lacks " + restrict},
		{name: "leftover nullable column", change: func(fp, _ map[string]bool) { fp["stories.idempotency_key"] = true }, wantWarning: "stories.idempotency_key are not in the schema"},
		{name: "leftover column of a table Babbel only updates", change: func(fp, _ map[string]bool) { fp["tts_settings.model required"] = true }, wantWarning: "tts_settings.model required are not in the schema"},
		{name: "leftover column that blocks inserts", change: func(fp, _ map[string]bool) { fp["bulletin_jobs.target_date required"] = true }, wantProblem: "bulletin_jobs.target_date required are not in the schema of Babbel 1.1 and change what an insert"},
		// Extra keys refuse or delete writes Babbel makes; an extra index only
		// costs time.
		{name: "extra unique key", change: func(fp, _ map[string]bool) { fp["stories unique (status)"] = true }, wantProblem: "stories unique (status) are not in the schema"},
		{name: "extra foreign key", change: func(fp, _ map[string]bool) {
			fp["stories foreign key (old_voice) references voices (id) on delete CASCADE"] = true
		}, wantProblem: "stories foreign key (old_voice)"},
		{name: "extra index", change: func(fp, _ map[string]bool) { fp["stories index idx_old (title)"] = true }, wantWarning: "stories index idx_old (title) are not in the schema"},
		{name: "missing index", change: func(fp, _ map[string]bool) {
			delete(fp, "audit_events index idx_audit_entity (entity_type,entity_id,occurred_at)")
		}, wantProblem: "it lacks audit_events index idx_audit_entity"},
		{name: "latin1", change: func(_, latin map[string]bool) { latin["users"] = true }, wantWarning: "tables users are not utf8mb4"},
		{name: "latin1 in a table Babbel does not have", change: func(_, latin map[string]bool) { latin["wp_posts"] = true }},
	}
	contains := func(list []string, want string) bool {
		return slices.ContainsFunc(list, func(p string) bool { return strings.Contains(p, want) })
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fingerprint, notUTF8MB4 := baseFingerprintLines(), map[string]bool{}
			tt.change(fingerprint, notUTF8MB4)
			problems, warnings := checkAdoption(fingerprint, notUTF8MB4)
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
		})
	}
}

func TestMigrationPlanDescribe(t *testing.T) {
	plan := migrationPlan{adopt: true, warnings: []string{"x is not in the schema"}, run: []migration{{2, nil}}, current: 2}
	want := []string{
		"Accepted, with a warning: x is not in the schema",
		"A start would record that the database has the schema of Babbel 1.1",
		"A start would apply migration 2",
	}
	if got := plan.describe(); !slices.Equal(got, want) {
		t.Errorf("describe() = %q, want %q", got, want)
	}
	if got := (migrationPlan{current: 2}).describe(); !slices.Equal(got, []string{"The database is up to date at migration 2"}) {
		t.Errorf("describe() of an up to date plan = %q", got)
	}
}
