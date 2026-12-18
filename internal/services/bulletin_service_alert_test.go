package services

import (
	"encoding/json"
	"log/slog"
	"slices"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
)

// A missing processed file is a storage fault: it logs at Error even though
// the bulletin then fails with no_stories, which only logs at Warn.
func TestBulletinServiceLogsMissingStoryAudio(t *testing.T) {
	service := &BulletinService{config: &config.Config{Audio: config.AudioConfig{ProcessedPath: t.TempDir()}}}
	logs := testutil.CaptureLogs(t, slog.LevelInfo)

	if got, err := service.filterStoriesWithMissingAudio([]repository.BulletinStoryData{{ID: 42, AudioFile: "missing.wav"}}, 7, t.TempDir()); err != nil || len(got) != 0 {
		t.Fatalf("kept stories = %d, %v; want 0", len(got), err)
	}
	// Unmarshal rejects an empty buffer and a second record.
	var record map[string]any
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record["level"] != "ERROR" {
		t.Fatalf("logs = %s, want one ERROR record", logs)
	}
}

func TestLogMixedVoices(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelInfo)
	logMixedVoices(7, []repository.BulletinStoryData{{VoiceID: 11}, {VoiceID: 11}, {VoiceID: 22}})
	var record struct {
		Level    string
		VoiceIDs []int64 `json:"voice_ids"`
	}
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record.Level != "WARN" || !slices.Equal(record.VoiceIDs, []int64{11, 22}) {
		t.Fatalf("logs = %s, want one WARN record with voice IDs [11 22]", logs)
	}
}

func TestPrepareStoriesForPlaybackCapturesStationVoiceBeforeShuffle(t *testing.T) {
	stories := []repository.BulletinStoryData{{ID: 1, StationVoiceID: 11}, {ID: 2, StationVoiceID: 22}}

	stationVoiceID := prepareStoriesForPlayback(stories, func(n int, swap func(int, int)) {
		if n != 2 {
			t.Fatalf("shuffle size = %d, want 2", n)
		}
		swap(0, 1)
	})

	if stationVoiceID != 11 {
		t.Fatalf("station-voice = %d, want the first story's 11", stationVoiceID)
	}
	if stories[0].ID != 2 || stories[1].ID != 1 {
		t.Fatalf("stories = %+v, want injected shuffle to change playback order", stories)
	}
}

func TestForgetStationResolvesEveryStationAlert(t *testing.T) {
	alerts := &capturingAlerter{}
	(&BulletinService{alerts: alerts}).ForgetStation(t.Context(), 7)
	if want := []string{"bulletin:station:7", "bulletin_format:7", "bulletin_shortage:7", "bulletin_voice:7", "bulletin_breaking:7"}; !slices.Equal(alerts.resolved, want) {
		t.Fatalf("resolved = %v, want %v", alerts.resolved, want)
	}
}
