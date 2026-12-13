package audio

import (
	"fmt"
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

func writeAudioStub(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("audio"), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// writeTone writes a 48 kHz sine of frequency Hz and seconds length, mono for
// speech and stereo for a jingle, as Babbel stores them.
func writeTone(t *testing.T, ffmpegPath, path string, frequency int, seconds float64, channels int) {
	t.Helper()
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", fmt.Sprintf("sine=frequency=%d:duration=%g", frequency, seconds),
		"-ar", "48000", "-ac", fmt.Sprint(channels), "-y", path)
}

// A station-voice without intro, outro, loop or fade-out mixes exactly the
// graph Babbel built before these options existed, without probing any file.
func TestBuildBulletinMixWithoutSegmentsIsUnchanged(t *testing.T) {
	processedPath := t.TempDir()
	service := NewService(&config.Config{Audio: config.AudioConfig{ProcessedPath: processedPath}}, &alertRecorder{})
	voiceID := int64(4)
	station := &models.Station{ID: 3, PauseSeconds: 0.5}
	stories := []repository.BulletinStoryData{{Story: models.Story{ID: 11}}, {Story: models.Story{ID: 12}}}
	writeAudioStub(t, utils.JinglePath(service.config, station.ID, voiceID))

	inputs, filters, err := service.buildBulletinMix(t.Context(), station, stories, JingleContext{VoiceID: &voiceID, MixPoint: 2.5})
	if err != nil {
		t.Fatalf("buildBulletinMix: %v", err)
	}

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
	t.Parallel()
	service, ffmpegPath := newFFmpegService(t)
	processedPath := t.TempDir()
	service.config.Audio.ProcessedPath = processedPath
	service.alerts = &alertRecorder{}
	voiceID := int64(4)
	station := &models.Station{ID: 3, PauseSeconds: 0.5}
	// The stored durations are wrong on purpose: the files decide.
	stories := []repository.BulletinStoryData{
		{Story: models.Story{ID: 11, DurationSeconds: new(0.0)}},
		{Story: models.Story{ID: 12, DurationSeconds: new(40.0)}},
	}
	writeTone(t, ffmpegPath, utils.SegmentPath(service.config, station.ID, voiceID, models.SegmentIntro), 500, 1, 1)
	writeTone(t, ffmpegPath, utils.StoryPath(service.config, 11), 600, 1, 1)
	writeTone(t, ffmpegPath, utils.StoryPath(service.config, 12), 700, 2, 1)
	writeTone(t, ffmpegPath, utils.SegmentPath(service.config, station.ID, voiceID, models.SegmentOutro), 800, 1, 1)
	writeTone(t, ffmpegPath, utils.JinglePath(service.config, station.ID, voiceID), 200, 4, 2)
	jingle := JingleContext{VoiceID: &voiceID, MixPoint: 2.5, Intro: true, Outro: true, BedLoop: true, BedFadeOut: 4}

	inputs, filters, err := service.buildBulletinMix(t.Context(), station, stories, jingle)
	if err != nil {
		t.Fatalf("buildBulletinMix: %v", err)
	}

	wantInputs := []string{
		"-i", filepath.Join(processedPath, "station_3_voice_4_intro.wav"),
		"-i", filepath.Join(processedPath, "story_11.wav"),
		"-i", filepath.Join(processedPath, "story_12.wav"),
		"-i", filepath.Join(processedPath, "station_3_voice_4_outro.wav"),
		"-i", filepath.Join(processedPath, "station_3_voice_4_jingle.wav"),
	}
	// 1 + 1 + 2 + 1 seconds of speech, three 0.5 s pauses and the 2.5 s mix
	// point end the outro at 9 s. The 4 s jingle repeats its last 1.5 s.
	wantFilters := []string{
		"[0:a]apad=pad_dur=500ms[padded0]",
		"[1:a]apad=pad_dur=500ms[padded1]",
		"[2:a]apad=pad_dur=500ms[padded2]",
		"[3:a]anull[padded3]",
		"[padded0][padded1][padded2][padded3]concat=n=4:v=0:a=1[concat_messages]",
		"[concat_messages]adelay=2500,apad=pad_dur=4000ms[messages]",
		"[messages]aformat=channel_layouts=stereo[messages_stereo]",
		"[4:a]asplit=2[bed_once][bed_rest]",
		"[bed_once]atrim=end=2.500[bed_head]",
		"[bed_rest]atrim=start=2.500,asetpts=PTS-STARTPTS,aloop=loop=-1:size=72000[bed_body]",
		"[bed_head][bed_body]concat=n=2:v=0:a=1[bed_looped]",
		"[bed_looped]afade=t=out:st=9.000:d=4.000[bed]",
		"[messages_stereo][bed]amix=inputs=2:duration=first:dropout_transition=0[mixed]",
	}
	if !slices.Equal(inputs, wantInputs) {
		t.Fatalf("inputs = %q, want %q", inputs, wantInputs)
	}
	if !slices.Equal(filters, wantFilters) {
		t.Fatalf("filters = %q, want %q", filters, wantFilters)
	}
}

func TestAvailableSegmentsDropsUnreadableParts(t *testing.T) {
	processedPath := t.TempDir()
	alerts := &alertRecorder{}
	service := NewService(&config.Config{Audio: config.AudioConfig{ProcessedPath: processedPath}}, alerts)
	voiceID := int64(4)
	station := &models.Station{ID: 3}
	writeAudioStub(t, utils.SegmentPath(service.config, station.ID, voiceID, models.SegmentIntro))

	got := service.AvailableSegments(t.Context(), station, JingleContext{VoiceID: &voiceID, Intro: true, Outro: true})

	if !got.Intro || got.Outro {
		t.Fatalf("got %+v, want the readable intro kept and the missing outro dropped", got)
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

	got := service.AvailableSegments(t.Context(), &models.Station{ID: 3}, JingleContext{Intro: true, Outro: true})

	if got.Intro || got.Outro {
		t.Fatalf("got %+v, want no segments", got)
	}
	if len(alerts.events) != 0 {
		t.Fatalf("events = %+v, want none", alerts.events)
	}
}

// renderCase renders one story of storySeconds over a stereo jingle built by
// writeJingle and returns the service, the bulletin path and its length.
type renderCase struct {
	storySeconds float64
	storedStory  *float64
	writeJingle  func(t *testing.T, ffmpegPath, path string)
	jingle       JingleContext
}

func renderBulletin(t *testing.T, tc renderCase) (string, string, float64) {
	t.Helper()
	svc, ffmpegPath := newFFmpegService(t)
	svc.config.Audio.ProcessedPath = t.TempDir()
	voiceID := int64(1)
	tc.jingle.VoiceID = &voiceID
	station := &models.Station{ID: 1}
	stories := []repository.BulletinStoryData{{Story: models.Story{ID: 1, DurationSeconds: tc.storedStory}}}
	writeTone(t, ffmpegPath, utils.StoryPath(svc.config, 1), 3000, tc.storySeconds, 1)
	tc.writeJingle(t, ffmpegPath, utils.JinglePath(svc.config, station.ID, voiceID))
	outputPath := filepath.Join(t.TempDir(), "bulletin.wav")

	// Without ffprobe, every length has to come from a WAV header.
	ffprobePath := svc.config.Audio.FFprobePath
	svc.config.Audio.FFprobePath = ""
	seconds, err := svc.CreateBulletin(t.Context(), station, stories, tc.jingle, outputPath)
	if err != nil {
		t.Fatalf("CreateBulletin error: %v", err)
	}
	svc.config.Audio.FFprobePath = ffprobePath
	probed, err := svc.Duration(t.Context(), outputPath)
	if err != nil {
		t.Fatalf("Duration: %v", err)
	}
	// ffprobe prints six decimals, so they agree to within one sample.
	if math.Abs(seconds-probed) > 1.0/bulletinSampleRate {
		t.Fatalf("CreateBulletin returned %.6f s, the file is %.6f s", seconds, probed)
	}
	return ffmpegPath, outputPath, seconds
}

func assertSeconds(t *testing.T, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 0.05 {
		t.Fatalf("bulletin is %.3f s, want %.3f s", got, want)
	}
}

// jingleTone writes a 200 Hz bed of seconds length.
func jingleTone(seconds float64) func(*testing.T, string, string) {
	return func(t *testing.T, ffmpegPath, path string) {
		writeTone(t, ffmpegPath, path, 200, seconds, 2)
	}
}

// bedPeak measures the 200 Hz bed between start and end seconds, ignoring the
// 3 kHz story.
func bedPeak(t *testing.T, ffmpegPath, path string, start, end float64) loudnormStats {
	t.Helper()
	return measureLoudness(t, ffmpegPath, path,
		fmt.Sprintf("atrim=start=%g:end=%g", start, end), "lowpass=f=400", "lowpass=f=400")
}

// Without a loop, a jingle that ends before the speech leaves no fade-out
// tail, so the bulletin does not end in silence.
func TestService_CreateBulletinFadeWithoutLoopStopsAtShortJingle(t *testing.T) {
	t.Parallel()
	_, _, seconds := renderBulletin(t, renderCase{
		storySeconds: 4, writeJingle: jingleTone(3),
		jingle: JingleContext{MixPoint: 1, BedFadeOut: 5},
	})
	assertSeconds(t, seconds, 5)
}

// Without a loop, the tail is cut to the jingle that is left.
func TestService_CreateBulletinFadeWithoutLoopUsesTheRestOfTheJingle(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderBulletin(t, renderCase{
		storySeconds: 4, writeJingle: jingleTone(8),
		jingle: JingleContext{MixPoint: 1, BedFadeOut: 5},
	})
	assertSeconds(t, seconds, 8)
	if peak := bedPeak(t, ffmpegPath, path, 5.5, 6.5); peak.silent() {
		t.Fatal("bed is silent in the tail, want it to fade out over the rest of the jingle")
	}
}

// The fade starts at the real end of the speech, also when the stored story
// duration is 0, so the bed does not fade under the voice.
func TestService_CreateBulletinFadesAfterRealSpeech(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderBulletin(t, renderCase{
		storySeconds: 2, storedStory: new(0.0), writeJingle: jingleTone(1.5),
		jingle: JingleContext{MixPoint: 1, BedLoop: true, BedFadeOut: 2},
	})
	assertSeconds(t, seconds, 5)
	during := bedPeak(t, ffmpegPath, path, 2, 2.9)
	tail := bedPeak(t, ffmpegPath, path, 3.1, 3.5)
	if during.silent() || tail.silent() {
		t.Fatalf("bed peaks %.1f dBTP under the story and %.1f dBTP in the tail, want it audible in both",
			during.TruePeak, tail.TruePeak)
	}
	if end := bedPeak(t, ffmpegPath, path, 4.95, 5); !end.silent() && end.TruePeak > tail.TruePeak-20 {
		t.Fatalf("bed peaks %.1f dBTP at the end against %.1f dBTP in the tail, want it faded", end.TruePeak, tail.TruePeak)
	}
}

// A loop repeats the jingle from the mix point, so the sting before the voice
// starts is heard once.
func TestService_CreateBulletinLoopsFromMixPoint(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderBulletin(t, renderCase{
		storySeconds: 5,
		writeJingle: func(t *testing.T, ffmpegPath, path string) {
			// A 1 s sting at 1 kHz, then 1 s of 200 Hz bed.
			runFFmpeg(t, ffmpegPath,
				"-f", "lavfi", "-i", "sine=frequency=1000:duration=1",
				"-f", "lavfi", "-i", "sine=frequency=200:duration=1",
				"-filter_complex", "[0:a][1:a]concat=n=2:v=0:a=1",
				"-ar", "48000", "-ac", "2", "-y", path)
		},
		jingle: JingleContext{MixPoint: 1, BedLoop: true},
	})
	assertSeconds(t, seconds, 6)
	sting := func(start, end float64) loudnormStats {
		return measureLoudness(t, ffmpegPath, path, fmt.Sprintf("atrim=start=%g:end=%g", start, end),
			"bandpass=f=1000:t=q:w=30", "bandpass=f=1000:t=q:w=30")
	}
	head := sting(0.1, 0.9)
	later := sting(2, 5.5)
	if head.silent() {
		t.Fatal("sting is silent before the mix point")
	}
	if !later.silent() && later.TruePeak > head.TruePeak-20 {
		t.Fatalf("sting peaks %.1f dBTP under the speech against %.1f dBTP before it, want it played once",
			later.TruePeak, head.TruePeak)
	}
	if bed := bedPeak(t, ffmpegPath, path, 4.5, 5.5); bed.silent() {
		t.Fatal("bed is silent at the end, want the loop to carry it under the whole story")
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
