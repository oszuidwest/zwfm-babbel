package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math"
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
	slot           models.StationVoicePart
	// path is the processed WAV the renderer reads.
	path string
	// The jingle's bed options.
	mixPoint, fadeOut float64
	bedLoop           bool
}

// voiceAsset is a station_voice_assets row.
type voiceAsset struct {
	file, kind                         string
	duration                           float64
	mixPoint, loopStart, loopEnd, fade sql.NullFloat64
}

// importStationVoiceAudio is the gate of migration 5. It copies every
// configured station-voice jingle, intro and outro that has no asset of its
// slot yet into the assets directory and records it in station_voice_assets,
// then verifies the asset of every configured recording. It reports each
// recording it could not import or verify, and is ready only when there is
// none. Running it again continues where it stopped: an existing asset counts
// as imported, and a copy without a row, left by an interrupted run, is
// overwritten by the next copy of the same recording.
func importStationVoiceAudio(ctx context.Context, conn *sql.Conn, cfg *config.Config) (bool, error) {
	recordings, err := stationVoiceRecordings(ctx, conn, cfg)
	if err != nil {
		return false, err
	}
	problems := 0
	for _, rec := range recordings {
		asset, err := importedAsset(ctx, conn, rec)
		if err != nil {
			return false, err
		}
		if asset == nil {
			asset, err = copyRecording(cfg, rec)
			if err == nil {
				if err := insertAsset(ctx, conn, rec, asset); err != nil {
					return false, err
				}
			}
		}
		if err == nil {
			err = verifyAsset(cfg, asset)
		}
		if err != nil {
			problems++
			logger.Error("Station-voice recording is not imported", "station", rec.station, "voice", rec.voice,
				"station_voice_id", rec.stationVoiceID, "slot", rec.slot, "error", err)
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
		files := map[models.StationVoicePart]*string{models.PartJingle: new(string), models.PartIntro: new(string), models.PartOutro: new(string)}
		if err := rows.Scan(&rec.stationVoiceID, &stationID, &voiceID, &rec.station, &rec.voice,
			files[models.PartJingle], files[models.PartIntro], files[models.PartOutro], &rec.mixPoint, &rec.bedLoop, &rec.fadeOut); err != nil {
			return nil, fmt.Errorf("read station-voice recordings: %w", err)
		}
		for _, part := range models.StationVoiceParts {
			if *files[part] != "" {
				rec.slot, rec.path = part, utils.StationVoicePath(cfg, stationID, voiceID, part)
				recordings = append(recordings, rec)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read station-voice recordings: %w", err)
	}
	return recordings, nil
}

// importedAsset returns the asset of rec's slot, or nil when there is none.
func importedAsset(ctx context.Context, conn *sql.Conn, rec recording) (*voiceAsset, error) {
	var a voiceAsset
	err := conn.QueryRowContext(ctx, `SELECT file, kind, duration_seconds, mix_point, loop_start, loop_end, fade_seconds
		FROM station_voice_assets WHERE station_voice_id = ? AND slot = ?`, rec.stationVoiceID, rec.slot).
		Scan(&a.file, &a.kind, &a.duration, &a.mixPoint, &a.loopStart, &a.loopEnd, &a.fade)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the %s asset of station-voice %d: %w", rec.slot, rec.stationVoiceID, err)
	}
	return &a, nil
}

func insertAsset(ctx context.Context, conn *sql.Conn, rec recording, a *voiceAsset) error {
	_, err := conn.ExecContext(ctx, `INSERT INTO station_voice_assets
		(station_voice_id, slot, kind, file, duration_seconds, mix_point, loop_start, loop_end, fade_seconds)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.stationVoiceID, rec.slot, a.kind, a.file, a.duration, a.mixPoint, a.loopStart, a.loopEnd, a.fade)
	if err != nil {
		return fmt.Errorf("record the %s asset of station-voice %d: %w", rec.slot, rec.stationVoiceID, err)
	}
	return nil
}

// copyRecording copies rec into the assets directory and returns its asset.
// The jingle becomes a sound with its mix point and fade; a loop runs from
// the mix point to the end of the file when the bed looped and there is audio
// after the mix point. The intro and outro become speech.
func copyRecording(cfg *config.Config, rec recording) (*voiceAsset, error) {
	length, err := audio.WAVDuration(rec.path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rec.path, err)
	}
	a := &voiceAsset{kind: "speech", duration: math.Round(length*1000) / 1000}
	if rec.slot == models.PartJingle {
		if rec.mixPoint < 0 || rec.mixPoint > a.duration || rec.fadeOut < 0 {
			return nil, fmt.Errorf("mix point %.2f s or fade %.2f s does not fit the %.3f s recording", rec.mixPoint, rec.fadeOut, a.duration)
		}
		a.kind = "sound"
		a.mixPoint = sql.NullFloat64{Float64: rec.mixPoint, Valid: true}
		a.fade = sql.NullFloat64{Float64: rec.fadeOut, Valid: true}
		if rec.bedLoop && a.duration > rec.mixPoint {
			a.loopStart = a.mixPoint
			a.loopEnd = sql.NullFloat64{Float64: a.duration, Valid: true}
		}
	}
	// The name follows from the recording, so a retry after a copy whose row
	// was never written overwrites that copy.
	a.file = fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "station_voice %d %s", rec.stationVoiceID, rec.slot)))[:32] + ".wav"
	if err := copyFile(rec.path, assetPath(cfg, a.file)); err != nil {
		return nil, fmt.Errorf("copy %s: %w", rec.path, err)
	}
	return a, nil
}

// verifyAsset checks that a's file is a readable WAV of the length its row
// records and that its cues fall inside it.
func verifyAsset(cfg *config.Config, a *voiceAsset) error {
	length, err := audio.WAVDuration(assetPath(cfg, a.file))
	if err != nil {
		return fmt.Errorf("verify asset file: %w", err)
	}
	if math.Abs(length-a.duration) > 0.0005+1e-9 {
		return fmt.Errorf("asset file %s lasts %.3f s, its row records %.3f s", a.file, length, a.duration)
	}
	for _, cue := range []sql.NullFloat64{a.mixPoint, a.loopStart, a.loopEnd} {
		if cue.Valid && (cue.Float64 < 0 || cue.Float64 > a.duration) {
			return fmt.Errorf("asset %s has a cue at %.3f s outside its %.3f s recording", a.file, cue.Float64, a.duration)
		}
	}
	return nil
}

// assetPath returns where an asset file lives: in assets beside the processed
// audio directory.
func assetPath(cfg *config.Config, file string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(cfg.Audio.ProcessedPath)), "assets", file)
}

// copyFile writes src to dst through a temporary file beside dst, so dst is
// either absent or complete, and syncs the directory, so a row written after
// it never outlives the name.
func copyFile(src, dst string) (err error) {
	// #nosec G301 - 0755 is appropriate for audio directories
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src) // #nosec G304 - src is a station-voice path Babbel builds from IDs
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644) // #nosec G302 G304 - audio files are world readable like FFmpeg's output
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Sync(), out.Close()); err == nil {
		err = os.Rename(tmp, dst)
	}
	if err == nil {
		err = syncDir(filepath.Dir(dst))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func syncDir(path string) error {
	dir, err := os.Open(path) // #nosec G304 - the assets directory Babbel builds from its config
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
