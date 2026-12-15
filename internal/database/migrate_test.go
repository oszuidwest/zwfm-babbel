package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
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

// A shipped step must stay present and unchanged. Append its digest here when it ships.
func TestMigrations(t *testing.T) {
	shipped := []string{
		"81d15f889d5d14bb9997b554d63d845c96d258f7c4d157219ace0e9ec783599b",
		"2c5bf5ad2d8f51d5e32ddf051215298fd29f0145605ba324edb59f9e4b1348c9",
	}
	if len(migrations) < len(shipped) {
		t.Fatalf("have %d migrations, want at least %d shipped steps", len(migrations), len(shipped))
	}
	for i, step := range migrations {
		if want := i + 1; step.version != want {
			t.Errorf("migrations[%d] has version %d, want %d", i, step.version, want)
		}
		if len(step.statements) == 0 {
			t.Errorf("migration %d has no statements", step.version)
		}
		if i < len(shipped) {
			got := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(step.statements, ";\n"))))
			if got != shipped[i] {
				t.Errorf("migration %d has digest %s, want %s: it shipped and must not change", step.version, got, shipped[i])
			}
		}
	}
}

func TestPendingMigrations(t *testing.T) {
	steps := []migration{{1, []string{"a"}}, {2, []string{"b"}}, {3, []string{"c"}}}
	tests := []struct {
		name        string
		applied     map[int]bool
		wantPending []int
		wantErr     string
	}{
		{name: "up to date", applied: map[int]bool{1: true, 2: true, 3: true}},
		{name: "pending in order", applied: map[int]bool{1: true}, wantPending: []int{2, 3}},
		{name: "newer database", applied: map[int]bool{1: true, 5: true}, wantErr: "records migration 5"},
		// A step runs at most once, also when it stopped halfway.
		{name: "stopped halfway", applied: map[int]bool{1: true, -2: true}, wantErr: "migration 2 started and did not finish"},
		{name: "gap", applied: map[int]bool{2: true}, wantErr: "records migration 2 but not 1"},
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

func TestDescribe(t *testing.T) {
	gates := map[int]gate{3: func(context.Context, *sql.Conn) (bool, error) { return false, nil }}
	if got, want := describe([]migration{{2, nil}, {3, nil}}, gates, 3), []string{"A start would apply migration 2", "A start would apply migration 3 if its precondition holds, and otherwise wait with the later ones"}; !slices.Equal(got, want) {
		t.Errorf("describe() = %q, want %q", got, want)
	}
	if got := describe(nil, nil, 2); !slices.Equal(got, []string{"The database is up to date at migration 2"}) {
		t.Errorf("describe() of an up to date database = %q", got)
	}
}
