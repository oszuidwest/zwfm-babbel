-- Adds a spoken intro and outro to station-voices, and the bed options that
-- shape how the jingle ends. The defaults keep every bulletin as it was.
ALTER TABLE station_voices
    ADD COLUMN intro_file VARCHAR(255) NOT NULL DEFAULT '' AFTER audio_file,
    ADD COLUMN intro_duration_seconds DECIMAL(8,2) NULL AFTER intro_file,
    ADD COLUMN outro_file VARCHAR(255) NOT NULL DEFAULT '' AFTER intro_duration_seconds,
    ADD COLUMN outro_duration_seconds DECIMAL(8,2) NULL AFTER outro_file,
    ADD COLUMN bed_loop BOOLEAN NOT NULL DEFAULT FALSE AFTER mix_point,
    ADD COLUMN bed_fade_out DECIMAL(5,2) NOT NULL DEFAULT 0.0 AFTER bed_loop;
INSERT INTO schema_migrations (version) VALUES (22);
