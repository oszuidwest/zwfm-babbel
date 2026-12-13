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
	// loadSnapshot loads 001 into an empty database.
	loadSnapshot bool
	// baseline records 001 to 021 on a database that does not record its
	// migrations yet.
	baseline bool
	// warnings are leftovers the baseline accepts, for the log.
	warnings []string
	run      []migration
	// current is the highest shipped version.
	current int
}

// planRun decides what the run does. It reads the database and changes
// nothing.
func planRun(ctx context.Context, conn *sql.Conn, shipped []migration) (migrationPlan, error) {
	plan := migrationPlan{current: shipped[len(shipped)-1].version}
	tables, err := baseTables(ctx, conn)
	if err != nil {
		return plan, err
	}
	applied, err := recordedVersions(ctx, conn, tables)
	if err != nil {
		return plan, err
	}
	if applied == nil && (len(tables) == 0 || len(tables) == 1 && tables["schema_migrations"]) {
		plan.loadSnapshot = true
		return plan, nil
	}

	if applied == nil {
		facts, err := readSchemaFacts(ctx, conn, tables)
		if err != nil {
			return plan, err
		}
		problems, warnings := checkManualSchema(facts)
		if len(problems) > 0 {
			return plan, fmt.Errorf("the database does not record its migrations and its schema does not match migration %03d, so Babbel cannot tell which migrations it has: %s. Apply the migrations named here by hand as migrations/README.md describes, then start Babbel again. If this is a new install whose first start failed, empty the database instead",
				lastManualVersion, strings.Join(problems, "; "))
		}
		plan.baseline, plan.warnings = true, warnings
		applied = versionsUpTo(lastManualVersion)
	}

	plan.run, err = planMigrations(shipped, applied)
	return plan, err
}

// recordedVersions returns what schema_migrations records, or nil when the
// database does not record its migrations: it has no such table, or an empty
// one, which a run that stopped between creating and filling it leaves. It
// refuses a schema_migrations table of another shape, which another migration
// tool may have made.
func recordedVersions(ctx context.Context, conn *sql.Conn, tables map[string]bool) (map[int]bool, error) {
	if !tables["schema_migrations"] {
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
	applied, err := appliedVersions(ctx, conn)
	if err != nil || len(applied) == 0 {
		return nil, err
	}
	return applied, nil
}

func (p migrationPlan) logWarnings() {
	for _, warning := range p.warnings {
		logger.Warn("Database differs from the schema at migration 021, which Babbel accepts", "detail", warning)
	}
}

// steps lists what a start does to the database, in order.
func (p migrationPlan) steps() []string {
	if p.loadSnapshot {
		return []string{fmt.Sprintf("load migrations/%s into the empty database", snapshotFile)}
	}
	var steps []string
	if p.baseline {
		steps = append(steps, fmt.Sprintf("load migrations/%s to record migrations 001 to %03d", baselineFile, lastManualVersion))
	}
	for _, m := range p.run {
		steps = append(steps, "apply migrations/"+m.name)
	}
	return steps
}

// verify is the outcome with BABBEL_DB_AUTO_MIGRATE=false: an error that says
// what to do by hand, unless the database is up to date.
func (p migrationPlan) verify() error {
	if steps := p.steps(); len(steps) > 0 {
		return fmt.Errorf("the database is not up to date, and BABBEL_DB_AUTO_MIGRATE=false leaves it to you: %s, as migrations/README.md describes",
			strings.Join(steps, ", then "))
	}
	return nil
}

// describe is the outcome of -check-migrations: what a start would do.
func (p migrationPlan) describe() []string {
	var lines []string
	for _, warning := range p.warnings {
		lines = append(lines, "Accepted, with a warning: "+warning)
	}
	for _, step := range p.steps() {
		lines = append(lines, "A start would "+step)
	}
	if len(lines) == len(p.warnings) {
		lines = append(lines, fmt.Sprintf("The database is up to date at migration %03d", p.current))
	}
	return lines
}

func sortedNames(set map[string]bool) string {
	return strings.Join(slices.Sorted(maps.Keys(set)), ", ")
}
