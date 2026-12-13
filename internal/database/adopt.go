package database

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// baseFingerprint is the fingerprint of baseSchema, as schemaFingerprint
// reads it.
const baseFingerprint = `audit_events index idx_audit_entity (entity_type,entity_id,occurred_at)
audit_events index idx_audit_occurred (occurred_at,id)
audit_events index idx_audit_user (user_id,occurred_at)
audit_events unique (id)
audit_events.action required
audit_events.changes
audit_events.entity_id required
audit_events.entity_type required
audit_events.id
audit_events.occurred_at
audit_events.user_id
bulletin_jobs foreign key (bulletin_id) references bulletins (id) on delete SET NULL
bulletin_jobs foreign key (station_id) references stations (id) on delete CASCADE
bulletin_jobs index idx_bulletin_jobs_bulletin (bulletin_id)
bulletin_jobs index idx_bulletin_jobs_station (station_id)
bulletin_jobs index idx_bulletin_jobs_status (status)
bulletin_jobs unique (id)
bulletin_jobs.attempt
bulletin_jobs.bulletin_id
bulletin_jobs.completed_at
bulletin_jobs.created_at
bulletin_jobs.error_code
bulletin_jobs.error_detail
bulletin_jobs.id
bulletin_jobs.started_at
bulletin_jobs.station_id required
bulletin_jobs.status
bulletin_jobs.updated_at
bulletin_stories foreign key (bulletin_id) references bulletins (id) on delete CASCADE
bulletin_stories foreign key (story_id) references stories (id) on delete CASCADE
bulletin_stories index idx_bulletin_stories_bulletin_id (bulletin_id)
bulletin_stories index idx_bulletin_stories_story_id (story_id)
bulletin_stories unique (bulletin_id,story_id)
bulletin_stories unique (id)
bulletin_stories.bulletin_id required
bulletin_stories.created_at
bulletin_stories.id
bulletin_stories.story_id required
bulletin_stories.story_order required
bulletins foreign key (station_id) references stations (id) on delete RESTRICT
bulletins index idx_bulletins_file_purged_at (file_purged_at)
bulletins index idx_station_created (station_id,created_at)
bulletins unique (id)
bulletins.audio_file
bulletins.created_at
bulletins.duration_seconds
bulletins.file_purged_at
bulletins.file_size
bulletins.filename required
bulletins.id
bulletins.metadata
bulletins.station_id required
bulletins.story_count
pronunciation_rules unique (string_to_replace)
pronunciation_rules.case_sensitive
pronunciation_rules.created_at
pronunciation_rules.ipa required
pronunciation_rules.string_to_replace required
pronunciation_rules.updated_at
pronunciation_rules.word_boundaries
station_voices foreign key (station_id) references stations (id) on delete RESTRICT
station_voices foreign key (voice_id) references voices (id) on delete RESTRICT
station_voices index idx_station_voices_station_id (station_id)
station_voices index idx_station_voices_voice_id (voice_id)
station_voices unique (id)
station_voices unique (station_id,voice_id)
station_voices.audio_file
station_voices.created_at
station_voices.id
station_voices.mix_point
station_voices.station_id required
station_voices.updated_at
station_voices.voice_id required
stations unique (id)
stations unique (name)
stations.created_at
stations.id
stations.max_stories_per_block
stations.name required
stations.pause_seconds
stations.updated_at
stories foreign key (voice_id) references voices (id) on delete RESTRICT
stories index idx_stories_dates (start_date,end_date)
stories index idx_stories_is_breaking (is_breaking)
stories index idx_stories_status (status)
stories index idx_stories_voice_id (voice_id)
stories index idx_stories_weekdays (weekdays)
stories unique (external_id)
stories unique (id)
stories.audio_file
stories.created_at
stories.deleted_at
stories.duration_seconds
stories.end_date required
stories.external_id
stories.external_url
stories.id
stories.is_breaking
stories.metadata
stories.start_date required
stories.status
stories.text required
stories.title required
stories.updated_at
stories.voice_id
stories.weekdays
tts_settings unique (id)
tts_settings.apply_text_normalization required
tts_settings.id required
tts_settings.seed
tts_settings.stability required
tts_settings.tts_style_prefix required
tts_settings.updated_at
users index idx_users_email (email)
users index idx_users_role (role)
users index idx_users_suspended_at (suspended_at)
users unique (id)
users unique (oidc_issuer,oidc_subject)
users unique (username)
users.created_at
users.deleted_at
users.email
users.failed_login_attempts
users.full_name
users.id
users.last_login_at
users.locked_until
users.login_count
users.metadata
users.oidc_issuer
users.oidc_subject
users.password_changed_at
users.password_hash required
users.role
users.suspended_at
users.updated_at
users.username required
voices unique (id)
voices.created_at
voices.elevenlabs_voice_id
voices.id
voices.name required
voices.updated_at`

// updatedOnlyTables are tables Babbel never inserts into: tts_settings holds
// the one row the schema seeds.
var updatedOnlyTables = map[string]bool{"tts_settings": true}

// baseFingerprintLines returns the lines of baseFingerprint as a set.
func baseFingerprintLines() map[string]bool {
	set := map[string]bool{}
	for line := range strings.Lines(baseFingerprint) {
		set[strings.TrimSpace(line)] = true
	}
	return set
}

// fingerprintTable returns the table a fingerprint line is about.
func fingerprintTable(line string) string {
	return line[:strings.IndexAny(line, ". ")]
}

// babbelTables returns the tables of baseSchema.
func babbelTables() map[string]bool {
	tables := map[string]bool{}
	for line := range baseFingerprintLines() {
		tables[fingerprintTable(line)] = true
	}
	return tables
}

// checkAdoption compares the fingerprint of a database that records no
// migrations with that of baseSchema. Problems are what that schema has and
// the database lacks, and extra columns and keys that change what an insert
// or a delete does; warnings are other leftovers, which Babbel works with.
// Data is not compared.
func checkAdoption(fingerprint, notUTF8MB4 map[string]bool) (problems, warnings []string) {
	want := baseFingerprintLines()
	missing, blocking, leftover, latin := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for line := range want {
		if !fingerprint[line] {
			missing[line] = true
		}
	}
	for line := range fingerprint {
		if !want[line] {
			if blocks(line) {
				blocking[line] = true
			} else {
				leftover[line] = true
			}
		}
	}
	babbel := babbelTables()
	for table, bad := range notUTF8MB4 {
		if bad && babbel[table] {
			latin[table] = true
		}
	}
	if len(missing) > 0 {
		problems = append(problems, "it lacks "+sortedNames(missing))
	}
	if len(blocking) > 0 {
		problems = append(problems, sortedNames(blocking)+" are not in the schema of Babbel 1.1 and change what an insert or a delete does")
	}
	if len(leftover) > 0 {
		warnings = append(warnings, sortedNames(leftover)+" are not in the schema of Babbel 1.1; Babbel works with them")
	}
	if len(latin) > 0 {
		warnings = append(warnings, fmt.Sprintf("tables %s are not utf8mb4, so text such as emoji fails in them", sortedNames(latin)))
	}
	return problems, warnings
}

// blocks reports whether an extra line changes what Babbel's writes do: a
// column an insert must fill, a unique key or a foreign key. tts_settings
// only gets updated, so its columns never block.
func blocks(line string) bool {
	table := fingerprintTable(line)
	rest := line[len(table):]
	return strings.HasPrefix(rest, " unique ") || strings.HasPrefix(rest, " foreign key ") ||
		strings.HasSuffix(line, " required") && !updatedOnlyTables[table]
}

// schemaFingerprint reads, for Babbel's tables only, one line per column, with
// whether an insert must give it a value, per unique key, per other index by
// name, as the code forces some by name, and per whole foreign key with its
// delete rule. Names are matched byte for byte, whatever the collation.
func schemaFingerprint(ctx context.Context, conn *sql.Conn) (map[string]bool, error) {
	tables := slices.Sorted(maps.Keys(babbelTables()))
	in := "IN (" + strings.TrimSuffix(strings.Repeat("?, ", len(tables)), ", ") + ")"
	args := make([]any, 0, 3*len(tables))
	for range 3 {
		for _, table := range tables {
			args = append(args, table)
		}
	}
	// #nosec G202 -- in holds placeholders only.
	return queryMap[string, bool](ctx, conn, `SELECT CONCAT(TABLE_NAME, '.', COLUMN_NAME,
			IF(IS_NULLABLE = 'NO' AND COLUMN_DEFAULT IS NULL AND EXTRA NOT LIKE '%auto_increment%' AND EXTRA NOT LIKE '%GENERATED%', ' required', '')), TRUE
		FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND CAST(TABLE_NAME AS BINARY) `+in+`
		UNION ALL
		SELECT CONCAT(TABLE_NAME, IF(MAX(NON_UNIQUE) = 0, ' unique', CONCAT(' index ', INDEX_NAME)), ' (',
			GROUP_CONCAT(COALESCE(COLUMN_NAME, '(expression)'), IF(SUB_PART IS NULL, '', CONCAT('(', SUB_PART, ')')) ORDER BY SEQ_IN_INDEX), ')'), TRUE
		FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND CAST(TABLE_NAME AS BINARY) `+in+`
		GROUP BY TABLE_NAME, INDEX_NAME
		UNION ALL
		SELECT CONCAT(k.TABLE_NAME, ' foreign key (', GROUP_CONCAT(k.COLUMN_NAME ORDER BY k.ORDINAL_POSITION), ') references ',
			IF(CAST(MAX(k.REFERENCED_TABLE_SCHEMA) AS BINARY) = CAST(DATABASE() AS BINARY), '', CONCAT(MAX(k.REFERENCED_TABLE_SCHEMA), '.')),
			MAX(k.REFERENCED_TABLE_NAME), ' (', GROUP_CONCAT(k.REFERENCED_COLUMN_NAME ORDER BY k.ORDINAL_POSITION), ') on delete ',
			REPLACE(MAX(r.DELETE_RULE), 'NO ACTION', 'RESTRICT')), TRUE
		FROM information_schema.KEY_COLUMN_USAGE k
		JOIN information_schema.REFERENTIAL_CONSTRAINTS r
			ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.TABLE_NAME = k.TABLE_NAME AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
		WHERE k.TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME IS NOT NULL AND CAST(k.TABLE_NAME AS BINARY) `+in+`
		GROUP BY k.TABLE_NAME, k.CONSTRAINT_NAME`, args...)
}
