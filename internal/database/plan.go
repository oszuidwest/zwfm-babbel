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
	// present are pending migrations the database already has; they are
	// recorded without running.
	present []migration
	run     []migration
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
	if applied == nil && !hasTablesBesides(tables, "schema_migrations") {
		plan.loadSnapshot = true
		return plan, nil
	}

	var schema *schemaFacts
	if applied == nil {
		facts, err := readSchemaFacts(ctx, conn, tables)
		if err != nil {
			return plan, err
		}
		problems, warnings := checkManualSchema(facts)
		if len(problems) > 0 {
			return plan, manualSchemaError(ctx, conn, facts, problems)
		}
		plan.baseline, plan.warnings, schema = true, warnings, &facts
		applied = versionsUpTo(lastManualVersion)
	}

	pending, err := planMigrations(shipped, applied)
	if err != nil {
		return plan, err
	}
	for _, m := range pending {
		probe, ok := presentBeforeTracking[m.version]
		if ok && schema == nil {
			facts, err := readSchemaFacts(ctx, conn, tables)
			if err != nil {
				return plan, err
			}
			schema = &facts
		}
		if ok && probe.presentIn(*schema) {
			plan.present = append(plan.present, m)
		} else {
			plan.run = append(plan.run, m)
		}
	}
	return plan, nil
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
	columns, err := queryStrings(ctx, conn, `SELECT COLUMN_NAME FROM information_schema.COLUMNS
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

func hasTablesBesides(tables map[string]bool, except string) bool {
	for table := range tables {
		if table != except {
			return true
		}
	}
	return false
}

func manualSchemaError(ctx context.Context, conn *sql.Conn, schema schemaFacts, problems []string) error {
	if missingTables(schema) {
		hasData, err := holdsData(ctx, conn, schema.tables)
		if err != nil {
			return err
		}
		if !hasData {
			return fmt.Errorf("the database holds part of Babbel's tables, no stations and no users, which a first start that stopped while loading the schema leaves behind (%s). Drop its tables or recreate the database, then start Babbel again",
				strings.Join(problems, "; "))
		}
	}
	return fmt.Errorf("the database does not record its migrations and its schema does not match migration %03d, so Babbel cannot tell which migrations it has: %s. Apply the migrations named here by hand as migrations/README.md describes, then start Babbel again. If this is a new install whose first start failed, empty the database instead",
		lastManualVersion, strings.Join(problems, "; "))
}

func (p migrationPlan) logWarnings() {
	for _, warning := range p.warnings {
		logger.Warn("Database differs from the schema at migration 021, which Babbel accepts", "detail", warning)
	}
}

// verify is the outcome with BABBEL_DB_AUTO_MIGRATE=false: an error that says
// what to do by hand, unless the database is up to date.
func (p migrationPlan) verify() error {
	if p.loadSnapshot {
		return fmt.Errorf("the database is empty: load migrations/%s, or start once with BABBEL_DB_AUTO_MIGRATE=true", snapshotFile)
	}
	var steps []string
	if p.baseline {
		steps = append(steps, fmt.Sprintf("it does not record its migrations yet: load migrations/%s once", baselineFile))
	}
	if len(p.present) > 0 {
		steps = append(steps, fmt.Sprintf("it has %s but does not record %s: record each with INSERT INTO schema_migrations (version) VALUES (<number>)",
			migrationNames(p.present), pronoun(len(p.present))))
	}
	if len(p.run) > 0 {
		steps = append(steps, fmt.Sprintf("it lacks %s: apply them in this order as migrations/README.md describes", migrationNames(p.run)))
	}
	if len(steps) == 0 {
		logger.Info("Database schema is up to date", "version", p.current)
		return nil
	}
	return fmt.Errorf("the database is not up to date, and BABBEL_DB_AUTO_MIGRATE=false leaves it to you: %s", strings.Join(steps, "; "))
}

func pronoun(count int) string {
	if count == 1 {
		return "it"
	}
	return "them"
}

// describe is the outcome of -check-migrations: what a start would do.
func (p migrationPlan) describe() []string {
	if p.loadSnapshot {
		return []string{fmt.Sprintf("Would load migrations/%s into the empty database and record migrations 001 to %03d", snapshotFile, p.current)}
	}
	var lines []string
	if p.baseline {
		lines = append(lines, fmt.Sprintf("Would record migrations 001 to %03d as applied (migrations/%s)", lastManualVersion, baselineFile))
	}
	for _, warning := range p.warnings {
		lines = append(lines, "Accepted, with a warning: "+warning)
	}
	for _, m := range p.present {
		lines = append(lines, fmt.Sprintf("Would record migrations/%s, which the database already has", m.name))
	}
	for _, m := range p.run {
		lines = append(lines, "Would apply migrations/"+m.name)
	}
	if !p.baseline && len(p.present) == 0 && len(p.run) == 0 {
		lines = append(lines, fmt.Sprintf("The database is up to date at migration %03d", p.current))
	}
	return lines
}

func sortedNames(set map[string]bool) string {
	return strings.Join(slices.Sorted(maps.Keys(set)), ", ")
}
