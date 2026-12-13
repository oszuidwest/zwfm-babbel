package database

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// schemaFacts is what checkManualSchema needs to know about a database.
type schemaFacts struct {
	tables  map[string]bool
	columns map[string]bool // "table.column"
	// notUTF8MB4 lists the tables with another character set.
	notUTF8MB4 map[string]bool
	// cascading lists the foreign keys of stories and station_voices that
	// still cascade or set null on delete.
	cascading map[string]bool
}

// schemaCheck is one trace a migration up to 021 leaves in the schema. Babbel
// cannot see 015 and 016, which only change data; it assumes they were
// applied where the README asked for them.
type schemaCheck struct {
	file   string
	table  string
	column string // empty checks the table itself
	absent bool
}

var manualSchemaChecks = []schemaCheck{
	{file: "001_complete_schema.sql", table: "stations"},
	{file: "001_complete_schema.sql", table: "voices"},
	{file: "001_complete_schema.sql", table: "stories"},
	{file: "001_complete_schema.sql", table: "bulletins"},
	{file: "001_complete_schema.sql", table: "bulletin_stories"},
	{file: "001_complete_schema.sql", table: "users"},
	{file: "001_complete_schema.sql", table: "station_voices"},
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

// checkManualSchema lists what keeps a database that does not record its
// migrations from matching migration 021, each with the file that fixes it.
func checkManualSchema(schema schemaFacts) []string {
	var problems []string
	for _, check := range manualSchemaChecks {
		name, present := check.table, schema.tables[check.table]
		if check.column != "" {
			name = check.table + "." + check.column
			present = schema.columns[name]
		}
		switch {
		case check.absent && present:
			problems = append(problems, fmt.Sprintf("%s still exists (migrations/%s)", name, check.file))
		case !check.absent && !present:
			problems = append(problems, fmt.Sprintf("%s is missing (migrations/%s)", name, check.file))
		}
	}
	if len(schema.notUTF8MB4) > 0 {
		problems = append(problems, fmt.Sprintf("tables %s are not utf8mb4 (migrations/019_utf8mb4_tables.sql)", sortedNames(schema.notUTF8MB4)))
	}
	if len(schema.cascading) > 0 {
		problems = append(problems, fmt.Sprintf("foreign keys %s do not refuse a delete (migrations/020_refuse_delete_with_dependents.sql)", sortedNames(schema.cascading)))
	}
	return problems
}

func readSchemaFacts(ctx context.Context, conn *sql.Conn, tables map[string]bool) (schemaFacts, error) {
	columns, err := queryStrings(ctx, conn, `SELECT CONCAT(TABLE_NAME, '.', COLUMN_NAME) FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE()`)
	if err != nil {
		return schemaFacts{}, err
	}
	notUTF8MB4, err := queryStrings(ctx, conn, `SELECT TABLE_NAME FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE' AND TABLE_COLLATION NOT LIKE 'utf8mb4%'`)
	if err != nil {
		return schemaFacts{}, err
	}
	cascading, err := queryStrings(ctx, conn, `SELECT CONCAT(TABLE_NAME, '.', CONSTRAINT_NAME) FROM information_schema.REFERENTIAL_CONSTRAINTS
		WHERE CONSTRAINT_SCHEMA = DATABASE() AND TABLE_NAME IN ('stories', 'station_voices')
		AND DELETE_RULE IN ('CASCADE', 'SET NULL')`)
	if err != nil {
		return schemaFacts{}, err
	}
	return schemaFacts{tables: tables, columns: columns, notUTF8MB4: notUTF8MB4, cascading: cascading}, nil
}

func sortedNames(set map[string]bool) string {
	return strings.Join(slices.Sorted(maps.Keys(set)), ", ")
}
