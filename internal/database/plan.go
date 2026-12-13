package database

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// migrationPlan is what a run does to the database.
type migrationPlan struct {
	// create creates baseSchema in an empty database.
	create bool
	// adopt records baseVersion for a database Babbel 1.1 used, which records
	// no migrations.
	adopt bool
	// warnings are leftovers the adoption accepts, for the log.
	warnings []string
	run      []migration
	// current is the version the run brings the database to.
	current int
}

// planRun decides what the run does. It reads the database and changes
// nothing.
func planRun(ctx context.Context, conn *sql.Conn, steps []migration) (migrationPlan, error) {
	plan := migrationPlan{current: baseVersion}
	if len(steps) > 0 {
		plan.current = steps[len(steps)-1].version
	}
	tables, err := baseTables(ctx, conn)
	if err != nil {
		return plan, err
	}
	applied, err := recordedVersions(ctx, conn, tables)
	if err != nil {
		return plan, err
	}
	if len(applied) == 0 {
		delete(tables, "schema_migrations")
		if len(tables) == 0 {
			plan.create = true
		} else {
			fingerprint, err := schemaFingerprint(ctx, conn)
			if err != nil {
				return plan, err
			}
			problems, warnings := checkAdoption(fingerprint, tables)
			if len(problems) > 0 {
				return plan, fmt.Errorf("the database records no migrations and its schema does not match that of Babbel 1.1: %s. Babbel changes nothing. Bring an older database to Babbel 1.1 first, with the migrations of that release. If this is a new install whose first start failed, empty the database instead",
					strings.Join(problems, "; "))
			}
			plan.adopt, plan.warnings = true, warnings
		}
		applied = map[int]bool{baseVersion: true}
	}

	plan.run, err = pendingMigrations(steps, applied)
	return plan, err
}

// recordedVersions returns what schema_migrations records. None means the
// database records no migrations: it has no such table, or an empty one. It
// refuses a schema_migrations table of another shape, which another migration
// tool may have made.
func recordedVersions(ctx context.Context, conn *sql.Conn, tables map[string]bool) (map[int]bool, error) {
	if _, ok := tables["schema_migrations"]; !ok {
		return nil, nil
	}
	columns, err := queryMap[string, bool](ctx, conn, `SELECT COLUMN_NAME, TRUE FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'schema_migrations'`)
	if err != nil {
		return nil, err
	}
	if !maps.Equal(columns, map[string]bool{"version": true, "applied_at": true}) {
		return nil, fmt.Errorf("the database has a schema_migrations table with the columns %s, which Babbel did not create: another migration tool may use this database. Babbel changes nothing. Rename that table if no other tool needs it, then start Babbel again",
			sortedNames(columns))
	}
	return appliedVersions(ctx, conn)
}

func (p migrationPlan) logWarnings() {
	for _, warning := range p.warnings {
		logger.Warn("Database differs from the schema of Babbel 1.1, which Babbel accepts", "detail", warning)
	}
}

// describe is the outcome of -check-migrations: what a start would do.
func (p migrationPlan) describe() []string {
	var lines []string
	for _, warning := range p.warnings {
		lines = append(lines, "Accepted, with a warning: "+warning)
	}
	switch {
	case p.create:
		lines = append(lines, "A start would create the schema in the empty database")
	case p.adopt:
		lines = append(lines, "A start would record that the database has the schema of Babbel 1.1")
	}
	for _, step := range p.run {
		lines = append(lines, fmt.Sprintf("A start would apply migration %d", step.version))
	}
	if !p.create && !p.adopt && len(p.run) == 0 {
		lines = append(lines, fmt.Sprintf("The database is up to date at migration %d", p.current))
	}
	return lines
}

func sortedNames(set map[string]bool) string {
	return strings.Join(slices.Sorted(maps.Keys(set)), ", ")
}
