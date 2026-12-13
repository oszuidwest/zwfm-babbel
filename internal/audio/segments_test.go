package audio

import (
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

func seconds(v float64) *float64 { return &v }

func writeAudioStub(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("audio"), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// A station-voice without intro, outro, loop or fade-out mixes exactly the
// graph Babbel built before these options existed.
func TestBuildBulletinMixWithoutSegmentsIsUnchanged(t *testing.T) {
	processedPath := t.TempDir()
	service := NewService(&config.Config{Audio: config.AudioConfig{ProcessedPath: processedPath}}, &alertRecorder{})
	voiceID := int64(4)
	station := &models.Station{ID: 3, PauseSeconds: 0.5}
	stories := []repository.BulletinStoryData{{Story: models.Story{ID: 11}}, {Story: models.Story{ID: 12}}}
	writeAudioStub(t, utils.JinglePath(service.config, station.ID, voiceID))

	inputs, filters := service.buildBulletinMix(t.Context(), station, stories, JingleContext{VoiceID: &voiceID, MixPoint: 2.5})

	wantInputs := []string{
		"-i", filepath.Join(processedPath, "story_11.wav"),
		"-i", filepath.Join(processedPath, "story_12.wav"),
		"-i", filepath.Join(processedPath, "station_3_voice_4_jingle.wav"),
	}
	wantFilters := []string{
		"[0:a]apad=pad_dur=500ms[padded0]",
		"[1:a]anull[padded1]",
		"[padded0][padded1]concat=n=2:v=0:a=1[concat_messages]",
		"[concat_messages]adelay=2500[messages]",
		"[messages]aformat=channel_layouts=stereo[messages_stereo]",
		"[messages_stereo][2:a]amix=inputs=2:duration=first:dropout_transition=0[mixed]",
	}
	if !slices.Equal(inputs, wantInputs) {
		t.Fatalf("inputs = %q, want %q", inputs, wantInputs)
	}
	if !slices.Equal(filters, wantFilters) {
		t.Fatalf("filters = %q, want %q", filters, wantFilters)
	}
}

func TestBuildBulletinMixWithSegmentsAndBedOptions(t *testing.T) {
	processedPath := t.TempDir()
	service := NewService(&config.Config{Audio: config.AudioConfig{ProcessedPath: processedPath}}, &alertRecorder{})
	voiceID := int64(4)
	station := &models.Station{ID: 3, PauseSeconds: 0.5}
	stories := []repository.BulletinStoryData{
		{Story: models.Story{ID: 11, DurationSeconds: seconds(10)}},
		{Story: models.Story{ID: 12, DurationSeconds: seconds(20)}},
	}
	writeAudioStub(t, utils.JinglePath(service.config, station.ID, voiceID))
	jingle := JingleContext{
		VoiceID: &voiceID, MixPoint: 2.5,
		Intro: seconds(3), Outro: seconds(2),
		BedLoop: true, BedFadeOut: 4,
	}

	inputs, filters := service.buildBulletinMix(t.Context(), station, stories, jingle)

	wantInputs := []string{
		"-i", filepath.Join(processedPath, "station_3_voice_4_intro.wav"),
		"-i", filepath.Join(processedPath, "story_11.wav"),
		"-i", filepath.Join(processedPath, "story_12.wav"),
		"-i", filepath.Join(processedPath, "station_3_voice_4_outro.wav"),
		"-stream_loop", "-1",
		"-i", filepath.Join(processedPath, "station_3_voice_4_jingle.wav"),
	}
	// 3 + 10 + 20 + 2 seconds of speech, three 0.5 s pauses and the 2.5 s
	// mix point put the end of the outro at 39 s.
	wantFilters := []string{
		"[0:a]apad=pad_dur=500ms[padded0]",
		"[1:a]apad=pad_dur=500ms[padded1]",
		"[2:a]apad=pad_dur=500ms[padded2]",
		"[3:a]anull[padded3]",
		"[padded0][padded1][padded2][padded3]concat=n=4:v=0:a=1[concat_messages]",
		"[concat_messages]adelay=2500,apad=pad_dur=4000ms[messages]",
		"[messages]aformat=channel_layouts=stereo[messages_stereo]",
		"[4:a]afade=t=out:st=39.000:d=4.000[bed]",
		"[messages_stereo][bed]amix=inputs=2:duration=first:dropout_transition=0[mixed]",
	}
	if !slices.Equal(inputs, wantInputs) {
		t.Fatalf("inputs = %q, want %q", inputs, wantInputs)
	}
	if !slices.Equal(filters, wantFilters) {
		t.Fatalf("filters = %q, want %q", filters, wantFilters)
	}
	if got := BulletinSeconds(station, stories, jingle); got != 43 {
		t.Fatalf("BulletinSeconds = %v, want 43", got)
	}
}

func TestBulletinSecondsWithoutSegmentsMatchesStories(t *testing.T) {
	station := &models.Station{PauseSeconds: 1}
	stories := []repository.BulletinStoryData{
		{Story: models.Story{DurationSeconds: seconds(10)}},
		{Story: models.Story{}},
		{Story: models.Story{DurationSeconds: seconds(5)}},
	}

	if got := BulletinSeconds(station, stories, JingleContext{MixPoint: 2}); got != 19 {
		t.Fatalf("BulletinSeconds = %v, want 19", got)
	}
	if got := BulletinSeconds(station, stories[:1], JingleContext{}); got != 10 {
		t.Fatalf("BulletinSeconds of one story = %v, want 10", got)
	}
}

func TestAvailableSegmentsDropsUnreadableParts(t *testing.T) {
	processedPath := t.TempDir()
	alerts := &alertRecorder{}
	service := NewService(&config.Config{Audio: config.AudioConfig{ProcessedPath: processedPath}}, alerts)
	voiceID := int64(4)
	station := &models.Station{ID: 3}
	writeAudioStub(t, utils.SegmentPath(service.config, station.ID, voiceID, models.SegmentIntro))

	got := service.AvailableSegments(t.Context(), station, JingleContext{
		VoiceID: &voiceID, Intro: seconds(3), Outro: seconds(2), BedFadeOut: 4,
	})

	if got.Intro == nil || *got.Intro != 3 {
		t.Fatalf("Intro = %v, want the readable intro kept", got.Intro)
	}
	if got.Outro != nil {
		t.Fatalf("Outro = %v, want the missing outro dropped", *got.Outro)
	}
	if got.BedFadeOut != 0 {
		t.Fatalf("BedFadeOut = %v, want 0 without a jingle to fade", got.BedFadeOut)
	}
	if len(alerts.events) != 1 || alerts.events[0].Key != "bulletin:missing-outro:station:3" {
		t.Fatalf("events = %+v, want one missing-outro alert", alerts.events)
	}
	if len(alerts.resolved) != 1 || alerts.resolved[0] != "bulletin:missing-intro:station:3" {
		t.Fatalf("resolved = %v, want the intro recovery", alerts.resolved)
	}
}

func TestAvailableSegmentsWithoutVoiceKeepsNoSegments(t *testing.T) {
	alerts := &alertRecorder{}
	service := NewService(&config.Config{}, alerts)

	got := service.AvailableSegments(t.Context(), &models.Station{ID: 3}, JingleContext{
		Intro: seconds(3), Outro: seconds(2), BedFadeOut: 4,
	})

	if got.Intro != nil || got.Outro != nil || got.BedFadeOut != 0 {
		t.Fatalf("got %+v, want no segments and no fade-out", got)
	}
	if len(alerts.events) != 0 {
		t.Fatalf("events = %+v, want none", alerts.events)
	}
}

// The rendered bulletin is as long as BulletinSeconds says, with the bed
// looped under the outro and its fade-out.
func TestService_CreateBulletinWithSegmentsLoopsAndFadesBed(t *testing.T) {
	t.Parallel()
	svc, ffmpegPath := newFFmpegService(t)
	svc.config.Audio.ProcessedPath = t.TempDir()
	voiceID := int64(1)
	station := &models.Station{ID: 1, PauseSeconds: 0.5}
	stories := []repository.BulletinStoryData{{Story: models.Story{ID: 1, DurationSeconds: seconds(2)}}}
	jingle := JingleContext{VoiceID: &voiceID, MixPoint: 1, Intro: seconds(1), Outro: seconds(1), BedLoop: true, BedFadeOut: 2}

	speech := func(path string, duration string) {
		runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", "sine=frequency=1000:duration="+duration, "-ar", "48000", "-ac", "1", "-y", path)
	}
	speech(utils.StoryPath(svc.config, 1), "2")
	speech(utils.SegmentPath(svc.config, station.ID, voiceID, models.SegmentIntro), "1")
	speech(utils.SegmentPath(svc.config, station.ID, voiceID, models.SegmentOutro), "1")
	// A 2 s bed under a 7 s bulletin only reaches the end when it loops.
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", "sine=frequency=200:duration=2", "-af", "volume=-20dB",
		"-ar", "48000", "-ac", "2", "-y", utils.JinglePath(svc.config, station.ID, voiceID))
	outputPath := filepath.Join(t.TempDir(), "bulletin.wav")

	if err := svc.CreateBulletin(t.Context(), station, stories, jingle, outputPath); err != nil {
		t.Fatalf("CreateBulletin error: %v", err)
	}

	duration, err := svc.Duration(t.Context(), outputPath)
	if err != nil {
		t.Fatalf("Duration: %v", err)
	}
	if want := BulletinSeconds(station, stories, jingle); math.Abs(duration-want) > 0.05 {
		t.Fatalf("bulletin is %.3f s, want %.3f s", duration, want)
	}
	// The bed plays during the tail after the outro and has faded at the end.
	tail := measureLoudness(t, ffmpegPath, outputPath, "atrim=start=5.2:end=5.8")
	if tail.silent() {
		t.Fatal("bed is silent during the fade-out, want it to play on after the outro")
	}
	end := measureLoudness(t, ffmpegPath, outputPath, "atrim=start=6.9")
	if !end.silent() && end.TruePeak > tail.TruePeak-20 {
		t.Fatalf("bed at the end peaks at %.1f dBTP against %.1f dBTP in the tail, want it faded", end.TruePeak, tail.TruePeak)
	}
}

func TestSegmentPathsUseCanonicalNames(t *testing.T) {
	cfg := &config.Config{Audio: config.AudioConfig{ProcessedPath: "audio"}}
	for segment, want := range map[models.Segment]string{
		models.SegmentIntro: "station_2_voice_5_intro.wav",
		models.SegmentOutro: "station_2_voice_5_outro.wav",
	} {
		if got := utils.SegmentPath(cfg, 2, 5, segment); got != filepath.Join("audio", want) {
			t.Fatalf("SegmentPath(%s) = %q, want %q", segment, got, filepath.Join("audio", want))
		}
	}
}
