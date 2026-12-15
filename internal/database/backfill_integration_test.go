//go:build integration

package database

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// writeWAV writes a silent 8 kHz mono WAV of seconds.
func writeWAV(t *testing.T, path string, seconds float64) {
	t.Helper()
	if err := os.WriteFile(path, testutil.WAV(1, 8000, int(seconds*8000)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// voiceAssets returns every station_voice_assets row as "voice slot" to a
// description of its kind, length and cues.
func voiceAssets(t *testing.T, conn *sql.Conn) map[string]string {
	t.Helper()
	rows, err := conn.QueryContext(t.Context(), `SELECT v.name, a.slot, a.kind, a.duration_seconds,
		COALESCE(a.mix_point, -1), COALESCE(a.loop_start, -1), COALESCE(a.loop_end, -1), COALESCE(a.fade_seconds, -1)
		FROM station_voice_assets a JOIN station_voices sv ON sv.id = a.station_voice_id JOIN voices v ON v.id = sv.voice_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	got := map[string]string{}
	for rows.Next() {
		var voice, slot, kind string
		var duration, mix, loopStart, loopEnd, fade float64
		if err := rows.Scan(&voice, &slot, &kind, &duration, &mix, &loopStart, &loopEnd, &fade); err != nil {
			t.Fatal(err)
		}
		got[voice+" "+slot] = fmt.Sprintf("%s %g mix=%g loop=%g-%g fade=%g", kind, duration, mix, loopStart, loopEnd, fade)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

// notImported returns "voice slot" of every recording the import logged as
// not imported.
func notImported(t *testing.T, logs *bytes.Buffer) []string {
	t.Helper()
	var got []string
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(line, "Station-voice recording is not imported") && strings.Contains(line, `"station":"Noord"`) {
			for _, voice := range []string{"Anna", "Bram", "Cees", "Dirk"} {
				for _, slot := range []string{"jingle", "intro", "outro"} {
					if strings.Contains(line, `"voice":"`+voice+`"`) && strings.Contains(line, `"slot":"`+slot+`"`) {
						got = append(got, voice+" "+slot)
					}
				}
			}
		}
	}
	logs.Reset()
	return got
}

func checkLegacyColumns(t *testing.T, conn *sql.Conn, present bool, table string, names ...string) {
	t.Helper()
	columns, err := querySet[string](t.Context(), conn, `SELECT COLUMN_NAME FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '`+table+`'`)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if columns[name] != present {
			t.Errorf("%s.%s present = %t, want %t", table, name, columns[name], present)
		}
	}
}

// Migration 5 waits until every configured station-voice recording is an
// asset whose file checks out, and each start continues the import.
func TestImportStationVoiceAudioHoldsMigration5UntilEveryRecordingIsVerified(t *testing.T) {
	conn := openMigrationConn(t)
	dropAllTables(t)
	cfg := appConfig(t)
	cfg.Audio.ProcessedPath = filepath.Join(t.TempDir(), "processed")
	if err := os.MkdirAll(cfg.Audio.AssetsPath(), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate(t.Context(), conn, migrations[:4], nil, false, testLockWait); err != nil {
		t.Fatal(err)
	}

	mustExec(t, setupConn(t), `INSERT INTO stations (id, name) VALUES (1, 'Noord');
		INSERT INTO voices (id, name) VALUES (1, 'Anna'), (2, 'Bram'), (3, 'Cees'), (4, 'Dirk');
		INSERT INTO station_voices (id, station_id, voice_id, audio_file, intro_file, outro_file, mix_point, bed_loop, bed_fade_out) VALUES
			(1, 1, 1, 'a.wav', 'i.wav', 'o.wav', 2.5, TRUE, 1.5),
			(2, 1, 2, 'a.wav', '', '', 1, FALSE, 0),
			(3, 1, 3, 'a.wav', '', 'o.wav', 0, FALSE, 0),
			(4, 1, 4, 'a.wav', '', '', 6, TRUE, 0)`)
	path := func(voiceID int64, slot string) string {
		return filepath.Join(cfg.Audio.ProcessedPath, fmt.Sprintf(stationVoiceFile, 1, voiceID, slot))
	}
	writeWAV(t, path(1, "jingle"), 10)
	writeWAV(t, path(1, "intro"), 3)
	writeWAV(t, path(1, "outro"), 2)
	writeWAV(t, path(2, "jingle"), 4)
	writeWAV(t, path(3, "outro"), 2)
	writeWAV(t, path(4, "jingle"), 5) // the mix point at 6 s is past its end
	// Babbel 1.x leaves files of parts it no longer records.
	writeWAV(t, path(2, "intro"), 1)

	// An earlier run stopped after linking Anna's jingle, before its row.
	annaJingle, err := linkRecording(cfg, recording{stationVoiceID: 1, slot: "jingle", path: path(2, "jingle")})
	if err != nil {
		t.Fatal(err)
	}

	steps := append(slices.Clone(migrations),
		migration{6, []string{"ALTER TABLE stations ADD COLUMN after_the_gate INT NULL"}})
	gates := map[int]gate{5: func(ctx context.Context, conn *sql.Conn) (bool, error) {
		return importStationVoiceAudio(ctx, conn, cfg)
	}}
	logs := testutil.CaptureLogs(t, slog.LevelError)
	want := map[string]string{
		"Anna jingle": "sound 10 mix=2.5 loop=2.5-10 fade=1.5",
		"Anna intro":  "speech 3 mix=-1 loop=-1--1 fade=-1",
		"Anna outro":  "speech 2 mix=-1 loop=-1--1 fade=-1",
		"Bram jingle": "sound 4 mix=1 loop=-1--1 fade=0",
		"Cees outro":  "speech 2 mix=-1 loop=-1--1 fade=-1",
	}
	// start runs the migrations and checks the outcome: whether migration 5
	// and the one after it ran, the recordings logged as not imported and the
	// assets.
	start := func(wantApplied bool, wantNotImported ...string) {
		t.Helper()
		if _, err := migrate(t.Context(), conn, steps, gates, false, testLockWait); err != nil {
			t.Fatal(err)
		}
		if got := recorded(t, conn); slices.Contains(got, 5) != wantApplied || slices.Contains(got, 6) != wantApplied {
			t.Errorf("recorded %v, want 5 and 6 applied: %v", got, wantApplied)
		}
		checkLegacyColumns(t, conn, !wantApplied, "stations", "max_stories_per_block")
		checkLegacyColumns(t, conn, !wantApplied, "station_voices", "audio_file", "intro_file", "intro_duration_seconds",
			"outro_file", "outro_duration_seconds", "mix_point", "bed_loop", "bed_fade_out")
		if got := notImported(t, logs); !slices.Equal(got, wantNotImported) {
			t.Errorf("not imported = %v, want %v", got, wantNotImported)
		}
		if got := voiceAssets(t, conn); !maps.Equal(got, want) {
			t.Errorf("assets = %v, want %v", got, want)
		}
	}

	start(false, "Cees jingle", "Dirk jingle")
	// The import replaced the link of the stopped run with Anna's own jingle.
	copied, _ := os.ReadFile(utils.AssetPath(cfg, annaJingle.File))
	if source, _ := os.ReadFile(path(1, "jingle")); !bytes.Equal(copied, source) {
		t.Error("Anna's jingle asset is not her jingle")
	}

	// Staff fix Cees's jingle and Dirk's mix point. Bram's asset file goes
	// missing, and Cees's outro asset no longer has the length of its row.
	assetFile := func(voiceID int64, slot string) string {
		t.Helper()
		var file string
		if err := conn.QueryRowContext(t.Context(), "SELECT file FROM station_voice_assets WHERE station_voice_id = ? AND slot = ?", voiceID, slot).Scan(&file); err != nil {
			t.Fatal(err)
		}
		return utils.AssetPath(cfg, file)
	}
	writeWAV(t, path(3, "jingle"), 6)
	mustExec(t, conn, "UPDATE station_voices SET mix_point = 2 WHERE id = 4")
	bramJingle, ceesOutro := assetFile(2, "jingle"), assetFile(3, "outro")
	if err := os.Rename(bramJingle, bramJingle+".away"); err != nil {
		t.Fatal(err)
	}
	writeWAV(t, ceesOutro, 2.0005) // rounds to 2.001 s, but the row still holds 2.000
	want["Cees jingle"] = "sound 6 mix=0 loop=-1--1 fade=0"
	want["Dirk jingle"] = "sound 5 mix=2 loop=2-5 fade=0"
	start(false, "Bram jingle", "Cees outro")

	if err := os.Rename(bramJingle+".away", bramJingle); err != nil {
		t.Fatal(err)
	}
	writeWAV(t, ceesOutro, 2)
	// A replacement sound in the intro slot cannot serve as the old speech.
	mustExec(t, conn, "UPDATE station_voice_assets SET kind = 'sound' WHERE station_voice_id = 1 AND slot = 'intro'")
	want["Anna intro"] = "sound 3 mix=-1 loop=-1--1 fade=-1"
	start(false, "Anna intro")
	mustExec(t, conn, "UPDATE station_voice_assets SET kind = 'speech' WHERE station_voice_id = 1 AND slot = 'intro'")
	want["Anna intro"] = "speech 3 mix=-1 loop=-1--1 fade=-1"
	start(true)
}
