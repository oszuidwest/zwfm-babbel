package database

// The schema lives in code: migrations, from version 1 on. A new database
// gets every step, an older one the steps it has not recorded, so both end up
// the same.
//
// To change the schema, append a step with the next version. Never edit a
// step that has shipped: databases already have it.

// migration is one change to the schema.
type migration struct {
	version    int
	statements []string
}

// migrations are the changes to the schema, in order. Each statement runs on
// its own, and MySQL commits a schema change at once. A step that fails
// halfway stays half applied and recorded as -version, which stops the next
// start until someone completes it by hand.
var migrations = []migration{
	// The schema of Babbel 1.1. Babbel 1.2 recorded it for a database of
	// Babbel 1.1, which records no migrations.
	{1, baseSchema},
	{2, []string{
		// A spoken intro and outro per station-voice, and the bed options
		// that shape how the jingle ends. The defaults keep every bulletin
		// as it was.
		`ALTER TABLE station_voices
    ADD COLUMN intro_file VARCHAR(255) NOT NULL DEFAULT '' AFTER audio_file,
    ADD COLUMN intro_duration_seconds DECIMAL(8,2) NULL AFTER intro_file,
    ADD COLUMN outro_file VARCHAR(255) NOT NULL DEFAULT '' AFTER intro_duration_seconds,
    ADD COLUMN outro_duration_seconds DECIMAL(8,2) NULL AFTER outro_file,
    ADD COLUMN bed_loop BOOLEAN NOT NULL DEFAULT FALSE AFTER mix_point,
    ADD COLUMN bed_fade_out DECIMAL(5,2) NOT NULL DEFAULT 0.0 AFTER bed_loop`,
	}},
	{3, []string{
		// Named audio of a station and of a station-voice, which a format
		// places in the bulletin. Cues are in seconds into the file.
		`CREATE TABLE station_assets (
    id INT AUTO_INCREMENT PRIMARY KEY,
    station_id INT NOT NULL,
    slot VARCHAR(64) NOT NULL,
    kind ENUM('speech','sound') NOT NULL,
    file VARCHAR(255) NOT NULL,
    duration_seconds DECIMAL(10,3) NOT NULL,
    mix_point DECIMAL(10,3) NULL,
    loop_start DECIMAL(10,3) NULL,
    loop_end DECIMAL(10,3) NULL,
    fade_seconds DECIMAL(6,3) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_station_assets_slot (station_id, slot),
    CONSTRAINT fk_station_assets_station FOREIGN KEY (station_id) REFERENCES stations(id) ON DELETE RESTRICT
)`,
		`CREATE TABLE station_voice_assets (
    id INT AUTO_INCREMENT PRIMARY KEY,
    station_voice_id INT NOT NULL,
    slot VARCHAR(64) NOT NULL,
    kind ENUM('speech','sound') NOT NULL,
    file VARCHAR(255) NOT NULL,
    duration_seconds DECIMAL(10,3) NOT NULL,
    mix_point DECIMAL(10,3) NULL,
    loop_start DECIMAL(10,3) NULL,
    loop_end DECIMAL(10,3) NULL,
    fade_seconds DECIMAL(6,3) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_station_voice_assets_slot (station_voice_id, slot),
    CONSTRAINT fk_station_voice_assets_station_voice FOREIGN KEY (station_voice_id) REFERENCES station_voices(id) ON DELETE RESTRICT
)`,
	}},
	{4, []string{
		// One voice per name, so two requests cannot both add the same name.
		`ALTER TABLE voices ADD UNIQUE KEY uq_voices_name (name)`,
		// The bulletin format per station, null until staff set one.
		`ALTER TABLE stations ADD COLUMN format JSON NULL`,
		// A counter that every recorded story change raises, so If-Match can
		// refuse a write based on an older read. It is in migration 4, before
		// the gated migration 5, because the story routes need it at once.
		`ALTER TABLE stories ADD COLUMN revision INT UNSIGNED NOT NULL DEFAULT 1`,
	}},
	dropOldStationVoiceColumns,
	{6, []string{
		// The voice a user reads with, so a client can list the stories that
		// still need their recording. Deleting the voice unlinks the user.
		`ALTER TABLE users
    ADD COLUMN voice_id INT NULL AFTER role,
    ADD CONSTRAINT fk_users_voice FOREIGN KEY (voice_id) REFERENCES voices(id) ON DELETE SET NULL`,
	}},
	{7, []string{
		// Lets several newsreaders record the same story. The story audio is
		// the recording of the story's own voice; this table holds those of
		// other voices, one per voice, in random files under the processed
		// audio directory.
		`CREATE TABLE story_recordings (
    story_id INT NOT NULL,
    voice_id INT NOT NULL,
    audio_file VARCHAR(255) NOT NULL,
    duration_seconds DECIMAL(8,2) NOT NULL,
    PRIMARY KEY (story_id, voice_id),
    CONSTRAINT fk_story_recordings_story FOREIGN KEY (story_id) REFERENCES stories(id) ON DELETE CASCADE,
    CONSTRAINT fk_story_recordings_voice FOREIGN KEY (voice_id) REFERENCES voices(id) ON DELETE RESTRICT
)`,
	}},
	{8, []string{
		// Lets a station keep each bulletin to one voice. The default keeps
		// every station as it was: a bulletin plays each story in its own
		// voice.
		`ALTER TABLE stations ADD COLUMN mix_voices BOOLEAN NOT NULL DEFAULT TRUE`,
	}},
	{9, []string{
		// The voice that reads a station's bulletins per weekday, 0 being
		// Sunday, when the station keeps each bulletin to one voice. The
		// voice must be linked to the station, which then cannot unlink it.
		`CREATE TABLE station_voice_roster (
    station_id INT NOT NULL,
    weekday TINYINT UNSIGNED NOT NULL,
    voice_id INT NOT NULL,
    PRIMARY KEY (station_id, weekday),
    CONSTRAINT chk_station_voice_roster_weekday CHECK (weekday <= 6),
    CONSTRAINT fk_station_voice_roster_station_voice FOREIGN KEY (station_id, voice_id)
        REFERENCES station_voices(station_id, voice_id) ON DELETE RESTRICT
)`,
	}},
}

// dropOldStationVoiceColumns is migration 5. It drops the columns that held
// the station-voice audio, the story count and the pause between stories,
// which a format now sets, and waits until importStationVoiceAudio has
// imported every recording.
var dropOldStationVoiceColumns = migration{5, []string{
	`ALTER TABLE station_voices
    DROP COLUMN audio_file,
    DROP COLUMN intro_file,
    DROP COLUMN intro_duration_seconds,
    DROP COLUMN outro_file,
    DROP COLUMN outro_duration_seconds,
    DROP COLUMN mix_point,
    DROP COLUMN bed_loop,
    DROP COLUMN bed_fade_out`,
	`ALTER TABLE stations
    DROP COLUMN max_stories_per_block,
    DROP COLUMN pause_seconds`,
}}

// baseSchema is the schema of Babbel 1.1.
var baseSchema = []string{
	`ALTER DATABASE CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`,
	`CREATE TABLE stations (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(255) NOT NULL UNIQUE,
    max_stories_per_block INT DEFAULT 5,
    pause_seconds DECIMAL(4,2) DEFAULT 2.0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
)`,
	`CREATE TABLE voices (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    elevenlabs_voice_id VARCHAR(255) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
)`,
	`CREATE TABLE stories (
    id INT AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(500) NOT NULL,
    text MEDIUMTEXT NOT NULL,
    voice_id INT NULL,
    audio_file VARCHAR(500) DEFAULT '',
    duration_seconds DECIMAL(8,2) DEFAULT 0,
    status VARCHAR(50) DEFAULT 'draft',
    start_date DATE NOT NULL,
    end_date DATE NOT NULL,
    weekdays TINYINT UNSIGNED NOT NULL DEFAULT 127,  -- Bitmask: Sun=1, Mon=2, Tue=4, Wed=8, Thu=16, Fri=32, Sat=64
    is_breaking BOOLEAN NOT NULL DEFAULT FALSE,
    metadata JSON,
    external_id VARBINARY(100) NULL,  -- Compares byte for byte on MySQL and MariaDB
    external_url VARBINARY(500) NULL,
    deleted_at TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY idx_stories_external_id (external_id),
    FOREIGN KEY (voice_id) REFERENCES voices(id) ON DELETE RESTRICT
)`,
	`CREATE TABLE bulletins (
    id INT AUTO_INCREMENT PRIMARY KEY,
    station_id INT NOT NULL,
    filename VARCHAR(500) NOT NULL,
    audio_file VARCHAR(255) NOT NULL DEFAULT '',
    duration_seconds DECIMAL(8,2) DEFAULT 0,
    file_size BIGINT DEFAULT 0,
    story_count INT DEFAULT 0,
    -- DATETIME columns hold UTC: the application session runs in UTC.
    file_purged_at DATETIME NULL,
    metadata JSON,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (station_id) REFERENCES stations(id),
    INDEX idx_station_created (station_id, created_at DESC),
    INDEX idx_bulletins_file_purged_at (file_purged_at)
)`,
	`CREATE TABLE bulletin_stories (
    id INT AUTO_INCREMENT PRIMARY KEY,
    bulletin_id INT NOT NULL,
    story_id INT NOT NULL,
    story_order INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (bulletin_id) REFERENCES bulletins(id) ON DELETE CASCADE,
    FOREIGN KEY (story_id) REFERENCES stories(id) ON DELETE CASCADE,
    UNIQUE KEY unique_bulletin_story (bulletin_id, story_id),
    INDEX idx_bulletin_stories_bulletin_id (bulletin_id),
    INDEX idx_bulletin_stories_story_id (story_id)
)`,
	`CREATE TABLE bulletin_jobs (
    id           BIGINT AUTO_INCREMENT PRIMARY KEY,
    station_id   INT NOT NULL,
    status       VARCHAR(20) NOT NULL DEFAULT 'queued',
    attempt      INT NOT NULL DEFAULT 0,
    bulletin_id  INT NULL,
    error_code   VARCHAR(100) NOT NULL DEFAULT '',
    error_detail VARCHAR(1000) NOT NULL DEFAULT '',
    started_at   DATETIME NULL,
    completed_at DATETIME NULL,
    created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT chk_bulletin_jobs_status CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    CONSTRAINT fk_bulletin_jobs_station FOREIGN KEY (station_id) REFERENCES stations(id) ON DELETE CASCADE,
    CONSTRAINT fk_bulletin_jobs_bulletin FOREIGN KEY (bulletin_id) REFERENCES bulletins(id) ON DELETE SET NULL,
    -- (status) serves the queued claim scan; (station_id) serves the station FK.
    INDEX idx_bulletin_jobs_status (status),
    INDEX idx_bulletin_jobs_station (station_id),
    INDEX idx_bulletin_jobs_bulletin (bulletin_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	`CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    full_name VARCHAR(255),
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(255),
    oidc_issuer VARBINARY(512) NULL,
    oidc_subject VARBINARY(255) NULL,
    UNIQUE INDEX idx_users_oidc_identity (oidc_issuer, oidc_subject),
    role VARCHAR(50) DEFAULT 'editor',
    suspended_at TIMESTAMP NULL,
    deleted_at TIMESTAMP NULL,
    last_login_at TIMESTAMP NULL,
    login_count INT DEFAULT 0,
    failed_login_attempts INT DEFAULT 0,
    locked_until TIMESTAMP NULL,
    password_changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    metadata JSON,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
)`,
	`CREATE INDEX idx_users_role ON users(role)`,
	`CREATE INDEX idx_users_email ON users(email)`,
	`CREATE INDEX idx_users_suspended_at ON users(suspended_at)`,
	`CREATE INDEX idx_stories_voice_id ON stories(voice_id)`,
	`CREATE INDEX idx_stories_status ON stories(status)`,
	`CREATE INDEX idx_stories_dates ON stories(start_date, end_date)`,
	`CREATE INDEX idx_stories_weekdays ON stories(weekdays)`,
	`CREATE INDEX idx_stories_is_breaking ON stories(is_breaking)`,
	`CREATE TABLE station_voices (
    id INT AUTO_INCREMENT PRIMARY KEY,
    station_id INT NOT NULL,
    voice_id INT NOT NULL,
    audio_file VARCHAR(255) NOT NULL DEFAULT '',
    mix_point DECIMAL(5,2) DEFAULT 0.0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (station_id) REFERENCES stations(id) ON DELETE RESTRICT,
    FOREIGN KEY (voice_id) REFERENCES voices(id) ON DELETE RESTRICT,
    UNIQUE KEY unique_station_voice (station_id, voice_id)
)`,
	`CREATE INDEX idx_station_voices_station_id ON station_voices(station_id)`,
	`CREATE INDEX idx_station_voices_voice_id ON station_voices(voice_id)`,
	`CREATE TABLE tts_settings (
    id                       INT             NOT NULL,
    stability                DECIMAL(3,2)    NOT NULL,
    apply_text_normalization VARCHAR(8)      NOT NULL,
    seed                     INT UNSIGNED    NULL,
    tts_style_prefix         VARCHAR(500)    NOT NULL,
    updated_at               TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP
                                             ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    CONSTRAINT chk_tts_settings_singleton          CHECK (id = 1),
    CONSTRAINT chk_tts_settings_stability          CHECK (stability        >= 0    AND stability        <= 1),
    CONSTRAINT chk_tts_settings_text_normalization CHECK (apply_text_normalization IN ('auto', 'on', 'off'))
)`,
	`INSERT INTO tts_settings (
    id, stability, apply_text_normalization, seed, tts_style_prefix
) VALUES (
    1, 0.80, 'auto', NULL, '[professional][news anchor][engaging]'
)
ON DUPLICATE KEY UPDATE id = id`,
	`CREATE TABLE pronunciation_rules (
    string_to_replace VARCHAR(255) NOT NULL PRIMARY KEY,
    ipa               VARCHAR(255) NOT NULL,
    case_sensitive    TINYINT(1)   NOT NULL DEFAULT 1,
    word_boundaries   TINYINT(1)   NOT NULL DEFAULT 1,
    created_at        TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at        TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_bin`,
	`-- Persistent history has no foreign keys or retention cleanup.
CREATE TABLE audit_events (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    occurred_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    user_id     BIGINT       NULL,
    entity_type VARCHAR(50)  NOT NULL,
    entity_id   BIGINT       NOT NULL,
    action      VARCHAR(50)  NOT NULL,
    changes     JSON         NULL,
    INDEX idx_audit_occurred (occurred_at, id),
    INDEX idx_audit_entity (entity_type, entity_id, occurred_at),
    INDEX idx_audit_user (user_id, occurred_at)
)`,
}
