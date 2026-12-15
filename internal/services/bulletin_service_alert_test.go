package services

import (
	"encoding/json"
	"log/slog"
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

	if got := service.filterStoriesWithMissingAudio([]repository.BulletinStoryData{{ID: 42}}, 7); len(got) != 0 {
		t.Fatalf("kept stories = %d, want 0", len(got))
	}
	// Unmarshal rejects an empty buffer and a second record.
	var record map[string]any
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record["level"] != "ERROR" {
		t.Fatalf("logs = %s, want one ERROR record", logs)
	}
}

func TestLogMixedVoicesRegardlessOfFirstStory(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelInfo)
	voiceOne, voiceTwo := int64(11), int64(22)
	logMixedVoices(7, []repository.BulletinStoryData{{ID: 1}, {ID: 2, VoiceID: &voiceOne}, {ID: 3, VoiceID: &voiceTwo}})
	var record map[string]any
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record["level"] != "WARN" {
		t.Fatalf("logs = %s, want one WARN record", logs)
	}
}

func TestPrepareStoriesForPlaybackCapturesJingleBeforeShuffle(t *testing.T) {
	voiceID := int64(11)
	stories := []repository.BulletinStoryData{
		{ID: 1, VoiceID: &voiceID, MixPoint: 5, IntroFile: "intro.wav", BedLoop: true, BedFadeOut: 2},
		{ID: 2, VoiceID: new(int64(22)), MixPoint: 0.5, OutroFile: "outro.wav"},
	}

	jingle := prepareStoriesForPlayback(stories, func(n int, swap func(int, int)) {
		if n != 2 {
			t.Fatalf("shuffle size = %d, want 2", n)
		}
		swap(0, 1)
	})

	// The first story's station-voice decides, also for the outro.
	if jingle.VoiceID != &voiceID || jingle.MixPoint != 5 || jingle.IntroFile != "intro.wav" || jingle.OutroFile != "" || !jingle.BedLoop || jingle.BedFadeOut != 2 {
		t.Fatalf("jingle = %+v, want the first story's voice, mix point, intro and bed options", jingle)
	}
	if stories[0].ID != 2 || stories[1].ID != 1 {
		t.Fatalf("stories = %+v, want injected shuffle to change playback order", stories)
	}
}
