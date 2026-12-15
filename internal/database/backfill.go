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

// stationVoiceSlots are the old station-voice recordings, in the order of
// their columns. Each becomes the asset of its slot.
var stationVoiceSlots = []string{"jingle", "intro", "outro"}

// stationVoiceFile names a station-voice recording in the processed
// directory by station, voice and slot.
const stationVoiceFile = "station_%d_voice_%d_%s.wav"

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
		imported, err := hasAsset(ctx, conn, rec)
		if err != nil {
			return false, err
		}
		if imported {
			continue
		}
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
		logger.Error(fmt.Sprintf("%d station-voice recordings are not imported as assets. The old station-voice audio stays until each is fixed: restore its file, upload the slot to /station-voices/{id}/assets/{slot} or remove the station-voice, then restart", problems))
	}
	return problems == 0, nil
}

// stationVoiceRecordings returns every recording the old columns configure.
func stationVoiceRecordings(ctx context.Context, conn *sql.Conn, cfg *config.Config) ([]recording, error) {
	rows, err := conn.QueryContext(ctx, `SELECT sv.id, sv.station_id, sv.voice_id, s.name, v.name,
		sv.audio_file, sv.intro_file, sv.outro_file, COALESCE(sv.mix_point, 0), sv.bed_loop <> 0, sv.bed_fade_out
		FROM station_voices sv JOIN stations s ON s.id = sv.station_id JOIN voices v ON v.id = sv.voice_id
		ORDER BY sv.id`)
	if err != nil {
		return nil, fmt.Errorf("read station-voice recordings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var recordings []recording
	for rows.Next() {
		var rec recording
		var stationID, voiceID int64
		var files [3]string // by stationVoiceSlots
		if err := rows.Scan(&rec.stationVoiceID, &stationID, &voiceID, &rec.station, &rec.voice,
			&files[0], &files[1], &files[2], &rec.mixPoint, &rec.bedLoop, &rec.fadeOut); err != nil {
			return nil, fmt.Errorf("read station-voice recordings: %w", err)
		}
		for i, slot := range stationVoiceSlots {
			if files[i] != "" {
				rec.slot = slot
				rec.path = filepath.Join(cfg.Audio.ProcessedPath, fmt.Sprintf(stationVoiceFile, stationID, voiceID, slot))
				recordings = append(recordings, rec)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read station-voice recordings: %w", err)
	}
	return recordings, nil
}

// hasAsset reports whether rec's slot has an asset.
func hasAsset(ctx context.Context, conn *sql.Conn, rec recording) (bool, error) {
	var n int
	err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM station_voice_assets WHERE station_voice_id = ? AND slot = ?",
		rec.stationVoiceID, rec.slot).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("read the %s asset of station-voice %d: %w", rec.slot, rec.stationVoiceID, err)
	}
	return n > 0, nil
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
