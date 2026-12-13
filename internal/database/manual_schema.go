package database

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
)

// schemaFacts is what checkManualSchema needs to know about a database.
type schemaFacts struct {
	tables map[string]bool
	// columns maps "table.column" to whether an insert must give it a value:
	// it is NOT NULL, has no default and is not filled by the database.
	columns map[string]bool
	// notUTF8MB4 lists Babbel's tables with another character set.
	notUTF8MB4 map[string]bool
	// foreignKeys maps "table.column->referenced_table" to the delete rule.
	foreignKeys map[string]string
}

// updatedOnlyTables are tables Babbel never inserts into: tts_settings holds
// the one row the schema seeds.
var updatedOnlyTables = map[string]bool{"tts_settings": true}

// schemaCheck is one trace a migration up to 021 leaves in the schema. Babbel
// cannot see 015 and 016, which only change data; it assumes they were
// applied where the README asked for them.
type schemaCheck struct {
	// file is the migration that leaves the trace. Empty marks a table every
	// Babbel database has, which no migration up to 021 adds.
	file   string
	table  string
	column string // empty checks the table itself
	// absent marks what a cleanup migration removes. Babbel works with it
	// still there, unless it blocks an insert.
	absent bool
}

var manualSchemaChecks = []schemaCheck{
	{table: "stations"},
	{table: "voices"},
	{table: "stories"},
	{table: "bulletins"},
	{table: "bulletin_stories"},
	{table: "users"},
	{table: "station_voices"},
	{file: "002_bulletin_file_purged_at.sql", table: "bulletins", column: "file_purged_at"},
	{file: "003_add_elevenlabs_voice_id.sql", table: "voices", column: "elevenlabs_voice_id"},
	{file: "004_add_is_breaking.sql", table: "stories", column: "is_breaking"},
	{file: "005_tts_settings.sql", table: "tts_settings"},
	{file: "007_pronunciation_rules.sql", table: "pronunciation_rules"},
	{file: "008_drop_legacy_tts_settings_columns.sql", table: "tts_settings", column: "model", absent: true},
	{file: "009_bulletin_jobs.sql", table: "bulletin_jobs"},
	{file: "010_drop_unsupported_eleven_v3_settings.sql", table: "tts_settings", column: "similarity_boost", absent: true},
	{file: "011_oidc_identity.sql", table: "users", column: "oidc_issuer"},
	{file: "012_drop_bulletin_job_target_date.sql", table: "bulletin_jobs", column: "target_date", absent: true},
	{file: "013_audit_events.sql", table: "audit_events"},
	{file: "017_drop_story_idempotency_key.sql", table: "stories", column: "idempotency_key", absent: true},
	{file: "018_story_external_id.sql", table: "stories", column: "external_id"},
	{file: "021_drop_user_sessions.sql", table: "user_sessions", absent: true},
}

// refusingForeignKeys are the keys 020 makes refuse a delete. They are matched
// by column rather than by name, because a database may have named them
// differently.
var refusingForeignKeys = []string{
	"stories.voice_id->voices",
	"station_voices.station_id->stations",
	"station_voices.voice_id->voices",
}

// checkManualSchema compares a database that does not record its migrations
// with migration 021. Problems are what the current code needs and does not
// find, each with the migration that brings it; warnings are leftovers that a
// cleanup migration removes and that Babbel works with.
func checkManualSchema(schema schemaFacts) (problems, warnings []string) {
	for _, check := range manualSchemaChecks {
		problem, warning := check.compare(schema)
		if problem != "" {
			problems = append(problems, problem)
		}
		if warning != "" {
			warnings = append(warnings, warning)
		}
	}
	if len(schema.notUTF8MB4) > 0 {
		warnings = append(warnings, fmt.Sprintf("tables %s are not utf8mb4, so text such as emoji fails in them; migrations/019_utf8mb4_tables.sql converts them", sortedNames(schema.notUTF8MB4)))
	}
	return append(problems, checkForeignKeys(schema)...), warnings
}

// compare returns a problem or a warning when the database differs from 021
// in what this check covers.
func (c schemaCheck) compare(schema schemaFacts) (problem, warning string) {
	name := c.table
	_, present := schema.tables[c.table]
	if c.column != "" {
		name = c.table + "." + c.column
		_, present = schema.columns[name]
	}
	switch {
	case !c.absent && !present && c.file == "":
		return fmt.Sprintf("table %s is missing", name), ""
	case !c.absent && !present:
		return fmt.Sprintf("%s is missing (migrations/%s)", name, c.file), ""
	case c.absent && present && schema.columns[name] && !updatedOnlyTables[c.table]:
		return fmt.Sprintf("%s is still there and needs a value Babbel does not give on insert (migrations/%s removes it)", name, c.file), ""
	case c.absent && present:
		return "", fmt.Sprintf("%s is still there; migrations/%s removes it", name, c.file)
	}
	return "", ""
}

func checkForeignKeys(schema schemaFacts) []string {
	var problems []string
	for _, key := range refusingForeignKeys {
		switch rule, ok := schema.foreignKeys[key]; {
		case !ok:
			problems = append(problems, fmt.Sprintf("foreign key %s is missing (migrations/020_refuse_delete_with_dependents.sql)", key))
		case rule != "RESTRICT" && rule != "NO ACTION":
			problems = append(problems, fmt.Sprintf("foreign key %s does %s on delete instead of refusing it (migrations/020_refuse_delete_with_dependents.sql)", key, rule))
		}
	}
	return problems
}

// isBabbelTable reports whether every Babbel database at 021 has the table.
func isBabbelTable(table string) bool {
	return slices.ContainsFunc(manualSchemaChecks, func(c schemaCheck) bool {
		return c.table == table && c.column == "" && !c.absent
	})
}

func readSchemaFacts(ctx context.Context, conn *sql.Conn, tables map[string]bool) (schemaFacts, error) {
	columns, err := queryMap[string, bool](ctx, conn, `SELECT CONCAT(TABLE_NAME, '.', COLUMN_NAME),
			IS_NULLABLE = 'NO' AND COLUMN_DEFAULT IS NULL AND EXTRA NOT LIKE '%auto_increment%' AND EXTRA NOT LIKE '%GENERATED%'
		FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()`)
	if err != nil {
		return schemaFacts{}, err
	}
	notUTF8MB4, err := queryMap[string, bool](ctx, conn, `SELECT TABLE_NAME, TRUE FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE' AND TABLE_COLLATION NOT LIKE 'utf8mb4%'`)
	if err != nil {
		return schemaFacts{}, err
	}
	maps.DeleteFunc(notUTF8MB4, func(table string, _ bool) bool { return !isBabbelTable(table) })
	foreignKeys, err := queryMap[string, string](ctx, conn, `SELECT CONCAT(k.TABLE_NAME, '.', k.COLUMN_NAME, '->', k.REFERENCED_TABLE_NAME), r.DELETE_RULE
		FROM information_schema.KEY_COLUMN_USAGE k
		JOIN information_schema.REFERENTIAL_CONSTRAINTS r
			ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.TABLE_NAME = k.TABLE_NAME AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
		WHERE k.TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME IS NOT NULL`)
	if err != nil {
		return schemaFacts{}, err
	}
	return schemaFacts{tables: tables, columns: columns, notUTF8MB4: notUTF8MB4, foreignKeys: foreignKeys}, nil
}
