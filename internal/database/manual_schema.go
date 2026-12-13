package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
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

// babbelTables are the tables of the snapshot, apart from schema_migrations.
var babbelTables = []string{
	"stations", "voices", "stories", "bulletins", "bulletin_stories", "bulletin_jobs",
	"users", "station_voices", "tts_settings", "pronunciation_rules", "audit_events",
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

// presenceProbe is a column or table whose presence shows that a migration is
// already in the database.
type presenceProbe struct {
	table  string
	column string // empty probes the table itself
}

// presentBeforeTracking names, for a migration after 021, a probe that shows
// it is already in a database that does not record it: one migrated by hand,
// or created from a snapshot that contained the migration, by a Babbel version
// that did not apply its own migrations. Only migrations that shipped in such
// a version need an entry. Babbel records them instead of running them again.
var presentBeforeTracking = map[int]presenceProbe{
	// 022 (station-voice intro and outro) may ship before this runner does.
	22: {table: "station_voices", column: "intro_file"},
}

func (p presenceProbe) presentIn(schema schemaFacts) bool {
	if p.column == "" {
		return schema.tables[p.table]
	}
	_, ok := schema.columns[p.table+"."+p.column]
	return ok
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

// missingTables reports whether a table every Babbel database has is missing,
// which a first start that stopped while loading the snapshot leaves.
func missingTables(schema schemaFacts) bool {
	for _, check := range manualSchemaChecks {
		if check.column == "" && !check.absent && !schema.tables[check.table] {
			return true
		}
	}
	return false
}

func readSchemaFacts(ctx context.Context, conn *sql.Conn, tables map[string]bool) (schemaFacts, error) {
	columns, err := readColumns(ctx, conn)
	if err != nil {
		return schemaFacts{}, err
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?, ", len(babbelTables)), ", ")
	args := make([]any, len(babbelTables))
	for i, table := range babbelTables {
		args[i] = table
	}
	// #nosec G202 -- only placeholders are concatenated.
	notUTF8MB4, err := queryStrings(ctx, conn, `SELECT TABLE_NAME FROM information_schema.TABLES
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE' AND TABLE_COLLATION NOT LIKE 'utf8mb4%'
		AND TABLE_NAME IN (`+placeholders+`)`, args...)
	if err != nil {
		return schemaFacts{}, err
	}
	foreignKeys, err := readForeignKeys(ctx, conn)
	if err != nil {
		return schemaFacts{}, err
	}
	return schemaFacts{tables: tables, columns: columns, notUTF8MB4: notUTF8MB4, foreignKeys: foreignKeys}, nil
}

func readColumns(ctx context.Context, conn *sql.Conn) (map[string]bool, error) {
	rows, err := conn.QueryContext(ctx, `SELECT CONCAT(TABLE_NAME, '.', COLUMN_NAME),
			IS_NULLABLE = 'NO' AND COLUMN_DEFAULT IS NULL AND EXTRA NOT LIKE '%auto_increment%' AND EXTRA NOT LIKE '%GENERATED%'
		FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()`)
	if err != nil {
		return nil, fmt.Errorf("read the columns: %w", err)
	}
	defer func() { _ = rows.Close() }()
	columns := map[string]bool{}
	for rows.Next() {
		var name string
		var required bool
		if err := rows.Scan(&name, &required); err != nil {
			return nil, fmt.Errorf("read the columns: %w", err)
		}
		columns[name] = required
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the columns: %w", err)
	}
	return columns, nil
}

func readForeignKeys(ctx context.Context, conn *sql.Conn) (map[string]string, error) {
	rows, err := conn.QueryContext(ctx, `SELECT CONCAT(k.TABLE_NAME, '.', k.COLUMN_NAME, '->', k.REFERENCED_TABLE_NAME), r.DELETE_RULE
		FROM information_schema.KEY_COLUMN_USAGE k
		JOIN information_schema.REFERENTIAL_CONSTRAINTS r
			ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.TABLE_NAME = k.TABLE_NAME AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
		WHERE k.TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("read the foreign keys: %w", err)
	}
	defer func() { _ = rows.Close() }()
	keys := map[string]string{}
	for rows.Next() {
		var key, rule string
		if err := rows.Scan(&key, &rule); err != nil {
			return nil, fmt.Errorf("read the foreign keys: %w", err)
		}
		keys[key] = rule
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the foreign keys: %w", err)
	}
	return keys, nil
}

// holdsData reports whether the stations or users table has a row. A first
// start that stopped while loading the snapshot leaves both empty.
func holdsData(ctx context.Context, conn *sql.Conn, tables map[string]bool) (bool, error) {
	for _, table := range []string{"stations", "users"} {
		if !tables[table] {
			continue
		}
		var found int
		// #nosec G202 -- the table name comes from the constant list above.
		err := conn.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM `"+table+"`)").Scan(&found)
		if err != nil {
			return false, fmt.Errorf("read %s: %w", table, err)
		}
		if found == 1 {
			return true, nil
		}
	}
	return false, nil
}
