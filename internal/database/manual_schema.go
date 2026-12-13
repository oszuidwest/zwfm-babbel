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
	// foreignKeys maps "table.column->referenced_table" to the delete rule.
	foreignKeys map[string]string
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
// it is already in a database that does not record its migrations yet. Such a
// database was migrated by hand, or created from a snapshot that contained the
// migration, by a Babbel version that did not apply its own migrations. Only
// migrations that shipped in such a version need an entry; the baseline
// records them as well when their probe is present, so they do not run twice.
var presentBeforeTracking = map[int]presenceProbe{
	// 022 (station-voice intro and outro) may ship before this runner does.
	22: {table: "station_voices", column: "intro_file"},
}

func (p presenceProbe) presentIn(schema schemaFacts) bool {
	if p.column == "" {
		return schema.tables[p.table]
	}
	return schema.columns[p.table+"."+p.column]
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

// missingTables reports whether checkManualSchema found a table of the
// snapshot missing, which a first start that stopped while loading it leaves.
func missingTables(schema schemaFacts) bool {
	for _, check := range manualSchemaChecks {
		if check.column == "" && !check.absent && !schema.tables[check.table] {
			return true
		}
	}
	return false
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
	foreignKeys, err := readForeignKeys(ctx, conn)
	if err != nil {
		return schemaFacts{}, err
	}
	return schemaFacts{tables: tables, columns: columns, notUTF8MB4: notUTF8MB4, foreignKeys: foreignKeys}, nil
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

func sortedNames(set map[string]bool) string {
	return strings.Join(slices.Sorted(maps.Keys(set)), ", ")
}
