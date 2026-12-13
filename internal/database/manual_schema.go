package database

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"strings"
)

// schemaAt021 is the fingerprint of the schema at migration 021, as
// schemaFingerprint reads it from testdata/schema_at_021.sql. 021 never
// changes, so neither does this file.
//
//go:embed schema_021.txt
var schemaAt021 string

// updatedOnlyTables are tables Babbel never inserts into: tts_settings holds
// the one row the schema seeds.
var updatedOnlyTables = map[string]bool{"tts_settings": true}

// fingerprintAt021 returns the lines of schemaAt021 as a set.
func fingerprintAt021() map[string]bool {
	set := map[string]bool{}
	for line := range strings.Lines(schemaAt021) {
		set[strings.TrimSpace(line)] = true
	}
	return set
}

// fingerprintTable returns the table a fingerprint line is about.
func fingerprintTable(line string) string {
	return line[:strings.IndexAny(line, ". ")]
}

// checkManualSchema compares the fingerprint of a database that does not
// record its migrations with that of migration 021. Problems are what 021 has
// and the database lacks, and extra columns that need a value Babbel does not
// give on insert; warnings are other leftovers in Babbel's tables, which
// Babbel works with. Tables Babbel does not have are left alone. Babbel cannot
// see data changes, such as 015, 016 and the UPDATE of 018; it assumes they
// were applied where the README asked for them.
func checkManualSchema(fingerprint, notUTF8MB4 map[string]bool) (problems, warnings []string) {
	want := fingerprintAt021()
	babbelTables := map[string]bool{}
	for line := range want {
		babbelTables[fingerprintTable(line)] = true
	}
	missing, blocking, leftover, latin := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for line := range want {
		if !fingerprint[line] {
			missing[line] = true
		}
	}
	for line := range fingerprint {
		table := fingerprintTable(line)
		switch {
		case want[line] || !babbelTables[table]:
		case strings.HasSuffix(line, " required") && !updatedOnlyTables[table]:
			blocking[line] = true
		default:
			leftover[line] = true
		}
	}
	for table, bad := range notUTF8MB4 {
		if bad && babbelTables[table] {
			latin[table] = true
		}
	}
	if len(missing) > 0 {
		problems = append(problems, "it lacks "+sortedNames(missing))
	}
	if len(blocking) > 0 {
		problems = append(problems, sortedNames(blocking)+" are not in 021 and need a value Babbel does not give on insert")
	}
	if len(leftover) > 0 {
		warnings = append(warnings, sortedNames(leftover)+" are not in 021; Babbel works with them")
	}
	if len(latin) > 0 {
		warnings = append(warnings, fmt.Sprintf("tables %s are not utf8mb4, so text such as emoji fails in them; migrations/019_utf8mb4_tables.sql converts them", sortedNames(latin)))
	}
	return problems, warnings
}

// schemaFingerprint reads one line per column, with whether an insert must
// give it a value, per unique key and per whole foreign key with its delete
// rule. Go compares the lines, so names match byte for byte, whatever the
// collation.
func schemaFingerprint(ctx context.Context, conn *sql.Conn) (map[string]bool, error) {
	return queryMap[string, bool](ctx, conn, `SELECT CONCAT(TABLE_NAME, '.', COLUMN_NAME,
			IF(IS_NULLABLE = 'NO' AND COLUMN_DEFAULT IS NULL AND EXTRA NOT LIKE '%auto_increment%' AND EXTRA NOT LIKE '%GENERATED%', ' required', '')), TRUE
		FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()
		UNION ALL
		SELECT CONCAT(TABLE_NAME, ' unique (', GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX), ')'), TRUE
		FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND NON_UNIQUE = 0
		GROUP BY TABLE_NAME, INDEX_NAME
		UNION ALL
		SELECT CONCAT(k.TABLE_NAME, ' foreign key (', GROUP_CONCAT(k.COLUMN_NAME ORDER BY k.ORDINAL_POSITION), ') references ',
			IF(CAST(MAX(k.REFERENCED_TABLE_SCHEMA) AS BINARY) = CAST(DATABASE() AS BINARY), '', CONCAT(MAX(k.REFERENCED_TABLE_SCHEMA), '.')),
			MAX(k.REFERENCED_TABLE_NAME), ' (', GROUP_CONCAT(k.REFERENCED_COLUMN_NAME ORDER BY k.ORDINAL_POSITION), ') on delete ',
			REPLACE(MAX(r.DELETE_RULE), 'NO ACTION', 'RESTRICT')), TRUE
		FROM information_schema.KEY_COLUMN_USAGE k
		JOIN information_schema.REFERENTIAL_CONSTRAINTS r
			ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.TABLE_NAME = k.TABLE_NAME AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
		WHERE k.TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME IS NOT NULL
		GROUP BY k.TABLE_NAME, k.CONSTRAINT_NAME`)
}
