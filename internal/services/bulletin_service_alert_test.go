package services

import (
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"testing"
	"time"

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

func TestPickReader(t *testing.T) {
	t.Parallel()
	played := time.Now()
	fresh := func(voice, id int64) repository.BulletinStoryData {
		return repository.BulletinStoryData{ID: id, StationVoiceID: voice}
	}
	repeat := func(voice, id int64) repository.BulletinStoryData {
		return repository.BulletinStoryData{ID: id, StationVoiceID: voice, LastUsedToday: &played}
	}
	breaking := func(voice, id int64) repository.BulletinStoryData {
		return repository.BulletinStoryData{ID: id, StationVoiceID: voice, IsBreaking: true, LastUsedToday: &played}
	}
	for _, tt := range []struct {
		name       string
		recordings []repository.BulletinStoryData
		want       map[int64][]int64 // Stories by voice, for each voice that may read.
	}{ // Voice 3 is incomplete.
		{"no recordings", nil, map[int64][]int64{0: nil}},
		{"equal voices draw lots for the first two stories",
			[]repository.BulletinStoryData{fresh(1, 5), fresh(2, 5), fresh(1, 6), fresh(2, 6), fresh(1, 7)},
			map[int64][]int64{1: {5, 6}, 2: {5, 6}}},
		{"a full bulletin beats a breaking story",
			[]repository.BulletinStoryData{breaking(1, 5), repeat(2, 6), repeat(2, 7)}, map[int64][]int64{2: {6, 7}}},
		{"a breaking story beats unplayed stories",
			[]repository.BulletinStoryData{breaking(1, 5), fresh(2, 6), fresh(2, 7), repeat(1, 8)}, map[int64][]int64{1: {5, 8}}},
		{"unplayed stories beat repeats",
			[]repository.BulletinStoryData{fresh(1, 5), repeat(1, 6), repeat(2, 6), repeat(2, 7)}, map[int64][]int64{1: {5, 6}}},
		{"a voice without its jingle leaves breaking stories to a complete one",
			[]repository.BulletinStoryData{breaking(3, 5), fresh(3, 6), repeat(2, 7), repeat(2, 8)}, map[int64][]int64{2: {7, 8}}},
		{"a shortage does not mix voices",
			[]repository.BulletinStoryData{fresh(1, 5), fresh(2, 6)}, map[int64][]int64{1: {5}, 2: {6}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := map[int64][]int64{}
			for range 100 { // Missing one of two equal voices has a chance of 2^-99.
				var voice int64
				var ids []int64
				for _, story := range pickReader(tt.recordings, map[int64]bool{3: true}, 2) {
					if voice != 0 && story.StationVoiceID != voice {
						t.Fatalf("voices %d and %d read one bulletin", voice, story.StationVoiceID)
					}
					voice, ids = story.StationVoiceID, append(ids, story.ID)
				}
				got[voice] = ids
			}
			if !maps.EqualFunc(got, tt.want, slices.Equal[[]int64]) {
				t.Fatalf("readers = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestForgetStationResolvesEveryStationAlert(t *testing.T) {
	alerts := &capturingAlerter{}
	(&BulletinService{alerts: alerts}).ForgetStation(t.Context(), 7)
	if want := []string{"bulletin:station:7", "bulletin_format:7", "bulletin_shortage:7", "bulletin_breaking:7"}; !slices.Equal(alerts.resolved, want) {
		t.Fatalf("resolved = %v, want %v", alerts.resolved, want)
	}
}
