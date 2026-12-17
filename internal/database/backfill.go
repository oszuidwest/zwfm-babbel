package database

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// recording is a jingle, intro or outro that a station-voice has configured
// in its old columns.
type recording struct {
	stationVoiceID int64
	station, voice string
	slot           string
	// path is the processed WAV the renderer reads.
	path string
	// The jingle's bed options.
	mixPoint, fadeOut float64
	bedLoop           bool
}

// importStationVoiceAudio is the gate of migration 5. It links every
// configured station-voice jingle, intro and outro that has no asset of its
// slot yet into the assets directory and records it in station_voice_assets.
// It reports each recording it could not import, and is ready only when there
// is none. Running it again continues where it stopped: an existing asset
// counts as imported, and the cleanup sweeps a link that an interrupted run
// left without a row.
func importStationVoiceAudio(ctx context.Context, conn *sql.Conn, cfg *config.Config) (bool, error) {
	recordings, err := stationVoiceRecordings(ctx, conn, cfg)
	if err != nil {
		return false, err
	}
	problems := 0
	for _, rec := range recordings {
		asset, err := linkRecording(cfg, rec)
		if err != nil {
			problems++
			logger.Error("Station-voice recording is not imported", "station", rec.station, "voice", rec.voice,
				"station_voice_id", rec.stationVoiceID, "slot", rec.slot, "error", err)
			continue
		}
		if err := insertAsset(ctx, conn, rec, asset); err != nil {
			return false, err
		}
	}
	if problems > 0 {
		logger.Error(fmt.Sprintf("%d station-voice recordings are not imported as assets. The old station-voice audio stays until each is fixed: restore its file, upload the slot to /station-voices/{id}/assets/{slot}, or delete the station-voice's imported slots and then the station-voice, then restart", problems))
	}
	return problems == 0, nil
}

// stationVoiceRecordings returns configured recordings whose slot still has no asset.
func stationVoiceRecordings(ctx context.Context, conn *sql.Conn, cfg *config.Config) ([]recording, error) {
	rows, err := conn.QueryContext(ctx, `SELECT sv.id, sv.station_id, sv.voice_id, s.name, v.name,
		r.slot, COALESCE(sv.mix_point, 0), sv.bed_loop <> 0, sv.bed_fade_out
		FROM (
			SELECT id, 'jingle' AS slot FROM station_voices WHERE audio_file <> ''
			UNION ALL SELECT id, 'intro' FROM station_voices WHERE intro_file <> ''
			UNION ALL SELECT id, 'outro' FROM station_voices WHERE outro_file <> ''
		) r
		JOIN station_voices sv ON sv.id = r.id
		JOIN stations s ON s.id = sv.station_id
		JOIN voices v ON v.id = sv.voice_id
		WHERE NOT EXISTS (SELECT 1 FROM station_voice_assets a WHERE a.station_voice_id = r.id AND a.slot = r.slot)
		ORDER BY sv.id, FIELD(r.slot, 'jingle', 'intro', 'outro')`)
	if err != nil {
		return nil, fmt.Errorf("read station-voice recordings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var recordings []recording
	for rows.Next() {
		var rec recording
		var stationID, voiceID int64
		if err := rows.Scan(&rec.stationVoiceID, &stationID, &voiceID, &rec.station, &rec.voice,
			&rec.slot, &rec.mixPoint, &rec.bedLoop, &rec.fadeOut); err != nil {
			return nil, fmt.Errorf("read station-voice recordings: %w", err)
		}
		rec.path = filepath.Join(cfg.Audio.ProcessedPath, fmt.Sprintf("station_%d_voice_%d_%s.wav", stationID, voiceID, rec.slot))
		recordings = append(recordings, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read station-voice recordings: %w", err)
	}
	return recordings, nil
}

func insertAsset(ctx context.Context, conn *sql.Conn, rec recording, a *models.Asset) error {
	_, err := conn.ExecContext(ctx, `INSERT INTO station_voice_assets
		(station_voice_id, slot, kind, file, duration_seconds, mix_point, loop_start, loop_end, fade_seconds)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.stationVoiceID, rec.slot, a.Kind, a.File, a.DurationSeconds, a.MixPoint, a.LoopStart, a.LoopEnd, a.FadeSeconds)
	if err != nil {
		return fmt.Errorf("record the %s asset of station-voice %d: %w", rec.slot, rec.stationVoiceID, err)
	}
	return nil
}

// linkRecording links rec into the assets directory and returns its asset.
// The jingle becomes a sound with its mix point and fade; a loop runs from
// the mix point to the end of the file when the bed looped and there is audio
// after the mix point. The intro and outro become speech.
func linkRecording(cfg *config.Config, rec recording) (*models.Asset, error) {
	length, err := audio.WAVDuration(rec.path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rec.path, err)
	}
	a := &models.Asset{Kind: models.AssetSpeech, DurationSeconds: models.RoundMillis(length)}
	if rec.slot == "jingle" {
		if !models.CueFits(rec.mixPoint, a.DurationSeconds) || rec.fadeOut < 0 {
			return nil, fmt.Errorf("mix point %.2f s or fade %.2f s does not fit the %.3f s recording", rec.mixPoint, rec.fadeOut, a.DurationSeconds)
		}
		a.Kind, a.MixPoint, a.FadeSeconds = models.AssetSound, &rec.mixPoint, &rec.fadeOut
		if rec.bedLoop && a.DurationSeconds > rec.mixPoint {
			a.LoopStart, a.LoopEnd = a.MixPoint, &a.DurationSeconds
		}
	}
	a.File = utils.NewAssetFilename()
	if err := os.Link(rec.path, utils.AssetPath(cfg, a.File)); err != nil {
		return nil, fmt.Errorf("link %s: %w", rec.path, err)
	}
	return a, nil
}
