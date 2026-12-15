package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// planRun returns the steps a start would apply. It reads the database and
// changes nothing.
func planRun(ctx context.Context, conn *sql.Conn, steps []migration) ([]migration, error) {
	tables, err := databaseTables(ctx, conn)
	if err != nil {
		return nil, err
	}
	applied, err := recordedVersions(ctx, conn, tables)
	if err != nil {
		return nil, err
	}
	delete(tables, "schema_migrations")
	if len(applied) == 0 && len(tables) > 0 {
		return nil, errors.New("the database has tables other than schema_migrations but records no migrations. Babbel changes nothing. Update a database of Babbel 1.1 with Babbel 1.2 first, which records its schema, and then with this version")
	}
	return pendingMigrations(steps, applied)
}

// recordedVersions returns what schema_migrations records. None means the
// database records no migrations: it has no such table, or an empty one. It
// refuses a schema_migrations table of another shape, which another migration
// tool may have made.
func recordedVersions(ctx context.Context, conn *sql.Conn, tables map[string]bool) (map[int]bool, error) {
	if !tables["schema_migrations"] {
		return nil, nil
	}
	columns, err := querySet[string](ctx, conn, `SELECT COLUMN_NAME FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'schema_migrations'`)
	if err != nil {
		return nil, err
	}
	if !maps.Equal(columns, map[string]bool{"version": true, "applied_at": true}) {
		return nil, fmt.Errorf("the database has a schema_migrations table with the columns %s, which Babbel did not create: another migration tool may use this database. Babbel changes nothing. Give Babbel a database of its own",
			strings.Join(slices.Sorted(maps.Keys(columns)), ", "))
	}
	return appliedVersions(ctx, conn)
}

// describe is the outcome of -check-migrations: what a start would do.
func describe(pending []migration, gates map[int]gate, current int) []string {
	if len(pending) == 0 {
		return []string{fmt.Sprintf("The database is up to date at migration %d", current)}
	}
	var lines []string
	for _, step := range pending {
		if gates[step.version] != nil {
			lines = append(lines, fmt.Sprintf("A start would apply migration %d if its precondition holds, and otherwise wait with the later ones", step.version))
			continue
		}
		lines = append(lines, fmt.Sprintf("A start would apply migration %d", step.version))
	}
	return lines
}
