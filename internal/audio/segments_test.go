package audio

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// writeAudioStub writes a silent mono WAV of seconds length.
func writeAudioStub(t *testing.T, path string, seconds float64) {
	t.Helper()
	if err := os.WriteFile(path, wavFixture(1, int(seconds*bulletinSampleRate)), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// planSeconds is a timeline in seconds.
type planSeconds struct {
	blocks [][2]float64
	// bed is loopFrom, loopLen, fadeFrom and end, or nil without a bed.
	bed []float64
	end float64
}

func TestPlanBulletin(t *testing.T) {
	voiceID := int64(4)
	jingle := func(loop bool, fadeOut float64) repository.BulletinMix {
		return repository.BulletinMix{VoiceID: &voiceID, MixPoint: 2.5, JingleFile: "jingle.wav", IntroFile: "intro.wav",
			OutroFile: "outro.wav", BedLoop: loop, BedFadeOut: fadeOut}
	}
	// Stories of 1 s and 2 s with 0.5 s pauses after a 2.5 s mix point end at 6 s.
	stories := [][2]float64{{2.5, 3.5}, {4, 6}}
	tests := []struct {
		name   string
		jingle repository.BulletinMix
		// files are the seconds of each station-voice part in the processed folder.
		files map[models.StationVoicePart]float64
		want  planSeconds
	}{{
		name:   "one-shot bed stops with the speech",
		jingle: jingle(false, 0),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 10},
		want:   planSeconds{blocks: stories, bed: []float64{0, 0, 6, 6}, end: 6},
	}, {
		name:   "one-shot bed stops at its end",
		jingle: jingle(false, 0),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 5},
		want:   planSeconds{blocks: stories, bed: []float64{0, 0, 6, 5}, end: 6},
	}, {
		name:   "intro and outro with a looped bed fading out",
		jingle: jingle(true, 4),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 4, models.PartIntro: 1, models.PartOutro: 1},
		want: planSeconds{
			blocks: [][2]float64{{2.5, 3.5}, {4, 5}, {5.5, 7.5}, {8, 9}},
			bed:    []float64{2.5, 1.5, 9, 13},
			end:    13,
		},
	}, {
		name:   "fade shortened to the rest of a one-shot bed",
		jingle: jingle(false, 4),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 7},
		want:   planSeconds{blocks: stories, bed: []float64{0, 0, 6, 7}, end: 7},
	}, {
		name:   "no fade after a one-shot bed ended",
		jingle: jingle(false, 4),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 5},
		want:   planSeconds{blocks: stories, bed: []float64{0, 0, 6, 5}, end: 6},
	}, {
		name:   "no loop without audio after the mix point",
		jingle: jingle(true, 0),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 2},
		want:   planSeconds{blocks: stories, bed: []float64{0, 0, 6, 2}, end: 6},
	}, {
		// The speech keeps its mix point without the jingle.
		name:   "missing station-voice files",
		jingle: jingle(true, 4),
		want:   planSeconds{blocks: stories, end: 6},
	}, {
		name:   "no voice",
		jingle: repository.BulletinMix{},
		want:   planSeconds{blocks: [][2]float64{{0, 1}, {1.5, 3.5}}, end: 3.5},
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := NewService(&config.Config{Audio: config.AudioConfig{ProcessedPath: t.TempDir()}})
			writeAudioStub(t, utils.StoryPath(service.config, 11), 1)
			writeAudioStub(t, utils.StoryPath(service.config, 12), 2)
			for part, seconds := range tt.files {
				writeAudioStub(t, utils.StationVoicePath(service.config, 3, voiceID, part), seconds)
			}

			plan, err := service.planBulletin(t.Context(), t.TempDir(), &models.Station{ID: 3, PauseSeconds: 0.5},
				[]repository.BulletinStoryData{{ID: 11}, {ID: 12}}, tt.jingle)
			if err != nil {
				t.Fatalf("planBulletin: %v", err)
			}
			got := planSeconds{end: float64(plan.end) / bulletinSampleRate}
			for _, b := range plan.blocks {
				got.blocks = append(got.blocks, [2]float64{float64(b.start) / bulletinSampleRate, float64(b.end) / bulletinSampleRate})
			}
			if b := plan.bed; b != nil {
				for _, f := range []int64{b.loopFrom, b.loopLen, b.fadeFrom, b.end} {
					got.bed = append(got.bed, float64(f)/bulletinSampleRate)
				}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("plan = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestStationVoiceFilesDropUnreadableSegments(t *testing.T) {
	processedPath := t.TempDir()
	service := NewService(&config.Config{Audio: config.AudioConfig{ProcessedPath: processedPath}})
	voiceID := int64(4)
	writeAudioStub(t, utils.StationVoicePath(service.config, 3, voiceID, models.PartIntro), 1)
	writeAudioStub(t, utils.StationVoicePath(service.config, 3, voiceID, models.PartJingle), 1)

	// Each flag selects only its own segment.
	if _, intro, outro := service.stationVoiceFiles(t.TempDir(), 3, repository.BulletinMix{VoiceID: &voiceID, JingleFile: "jingle.wav", OutroFile: "outro.wav"}); intro != "" || outro != "" {
		t.Fatalf("intro, outro = %q, %q; want the unset intro and the missing outro dropped", intro, outro)
	}
	dir := t.TempDir()
	if _, intro, _ := service.stationVoiceFiles(dir, 3, repository.BulletinMix{VoiceID: &voiceID, JingleFile: "jingle.wav", IntroFile: "intro.wav"}); filepath.Dir(intro) != dir {
		t.Fatalf("intro = %q, want the readable intro pinned in %s", intro, dir)
	}
}

// renderBulletin renders stories of storySeconds 0.5 s apart over a stereo
// jingle made from the FFmpeg filter graph bedSource and returns the FFmpeg
// path, the bulletin path and its length.
func renderBulletin(t *testing.T, storySeconds []float64, jingle repository.BulletinMix, bedSource string) (string, string, float64) {
	t.Helper()
	svc, ffmpegPath := newFFmpegService(t)
	svc.config.Audio.ProcessedPath = t.TempDir()
	voiceID := int64(1)
	jingle.VoiceID, jingle.JingleFile = &voiceID, "jingle.wav"
	station := &models.Station{ID: 1, PauseSeconds: 0.5}
	var stories []repository.BulletinStoryData
	for i, seconds := range storySeconds {
		story := repository.BulletinStoryData{ID: int64(i + 1)}
		runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", fmt.Sprintf("sine=frequency=3000:duration=%g", seconds),
			"-ar", "48000", "-ac", "1", "-y", utils.StoryPath(svc.config, story.ID))
		stories = append(stories, story)
	}
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", bedSource,
		"-ar", "48000", "-ac", "2", "-y", utils.StationVoicePath(svc.config, station.ID, voiceID, models.PartJingle))
	outputPath := filepath.Join(t.TempDir(), "bulletin.wav")

	// Without ffprobe, every length has to come from a WAV header.
	ffprobePath := svc.config.Audio.FFprobePath
	svc.config.Audio.FFprobePath = ""
	seconds, err := svc.CreateBulletin(t.Context(), station, stories, jingle, outputPath)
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
	_, _, seconds := renderBulletin(t, []float64{4}, repository.BulletinMix{MixPoint: 1, BedFadeOut: 5}, "sine=frequency=200:duration=3")
	assertSeconds(t, seconds, 5)
}

// Without a loop, the tail is cut to the jingle that is left.
func TestService_CreateBulletinFadeWithoutLoopUsesTheRestOfTheJingle(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderBulletin(t, []float64{4}, repository.BulletinMix{MixPoint: 1, BedFadeOut: 5}, "sine=frequency=200:duration=8")
	assertSeconds(t, seconds, 8)
	if peak := bedPeak(t, ffmpegPath, path, 5.5, 6.5); peak.silent() {
		t.Fatal("bed is silent in the tail, want it to fade out over the rest of the jingle")
	}
}

// The fade starts at the real end of the speech, so the bed does not fade
// under the voice.
func TestService_CreateBulletinFadesAfterRealSpeech(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderBulletin(t, []float64{2}, repository.BulletinMix{MixPoint: 1, BedLoop: true, BedFadeOut: 2}, "sine=frequency=200:duration=1.5")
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
	ffmpegPath, path, seconds := renderBulletin(t, []float64{5}, repository.BulletinMix{MixPoint: 1, BedLoop: true},
		// A 1 s sting at 1 kHz, then 1 s of 200 Hz bed.
		"sine=frequency=1000:duration=1[sting];sine=frequency=200:duration=1[bed];[sting][bed]concat=n=2:v=0:a=1")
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
	early := bedPeak(t, ffmpegPath, path, 1.2, 1.8)
	if late := bedPeak(t, ffmpegPath, path, 4.5, 5.5); late.TruePeak < early.TruePeak-6 {
		t.Fatalf("bed peaks %.1f dBTP at the end against %.1f dBTP early, want the loop to carry it under the whole story",
			late.TruePeak, early.TruePeak)
	}
}

// tonePeak measures the tone of frequency Hz between start and end seconds.
func tonePeak(t *testing.T, ffmpegPath, path string, frequency int, start, end float64) float64 {
	t.Helper()
	band := fmt.Sprintf("bandpass=f=%d:t=q:w=30", frequency)
	return measureLoudness(t, ffmpegPath, path, fmt.Sprintf("atrim=start=%g:end=%g", start, end), band, band).TruePeak
}

// The speech starts at the mix point with pauses between the stories, and
// keeps its level when a one-shot bed ends under it.
func TestService_CreateBulletinPlacesSpeech(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderBulletin(t, []float64{2, 2}, repository.BulletinMix{MixPoint: 1}, "sine=frequency=200:duration=2.5")
	assertSeconds(t, seconds, 5.5)
	under := tonePeak(t, ffmpegPath, path, 3000, 1.5, 2.3)
	after := tonePeak(t, ffmpegPath, path, 3000, 3.7, 5.3)
	if math.IsInf(under, -1) {
		t.Fatal("speech is silent under the bed")
	}
	for _, quiet := range [][2]float64{{0.1, 0.9}, {3.1, 3.4}} {
		if peak := tonePeak(t, ffmpegPath, path, 3000, quiet[0], quiet[1]); peak > under-30 {
			t.Errorf("speech peaks %.1f dBTP between %g s and %g s, want silence before the mix point and in the pause", peak, quiet[0], quiet[1])
		}
	}
	if math.Abs(after-under) > 0.5 {
		t.Fatalf("speech peaks %.1f dBTP under the bed and %.1f dBTP after it, want the same level", under, after)
	}
}

// A bulletin plays the files pinned before measuring, even when an upload
// replaces a story or a removal deletes the jingle before it renders.
func TestService_RenderBulletinPlaysPinnedFiles(t *testing.T) {
	t.Parallel()
	svc, ffmpegPath := newFFmpegService(t)
	svc.config.Audio.ProcessedPath = t.TempDir()
	voiceID := int64(1)
	storyPath := utils.StoryPath(svc.config, 1)
	jinglePath := utils.StationVoicePath(svc.config, 1, voiceID, models.PartJingle)
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", "sine=frequency=1000:duration=2", "-ar", "48000", "-ac", "1", "-y", storyPath)
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", "sine=frequency=200:duration=4", "-ar", "48000", "-ac", "2", "-y", jinglePath)

	plan, err := svc.planBulletin(t.Context(), t.TempDir(), &models.Station{ID: 1}, []repository.BulletinStoryData{{ID: 1}},
		repository.BulletinMix{VoiceID: &voiceID, MixPoint: 1, JingleFile: "jingle.wav"})
	if err != nil {
		t.Fatalf("planBulletin: %v", err)
	}
	replacement := filepath.Join(t.TempDir(), "story.wav")
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", "sine=frequency=3000:duration=1", "-ar", "48000", "-ac", "1", "-y", replacement)
	if err := os.Rename(replacement, storyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(jinglePath); err != nil {
		t.Fatal(err)
	}

	outputPath := filepath.Join(t.TempDir(), "bulletin.wav")
	seconds, err := svc.renderBulletin(t.Context(), plan, outputPath)
	if err != nil {
		t.Fatalf("renderBulletin: %v", err)
	}
	assertSeconds(t, seconds, 3)
	pinned := tonePeak(t, ffmpegPath, outputPath, 1000, 1.1, 2.9)
	if math.IsInf(pinned, -1) {
		t.Fatal("the pinned story is silent")
	}
	if replaced := tonePeak(t, ffmpegPath, outputPath, 3000, 1.1, 2.9); replaced > pinned-30 {
		t.Fatalf("replacement peaks %.1f dBTP against %.1f dBTP for the pinned story, want only the pinned story", replaced, pinned)
	}
	if bed := tonePeak(t, ffmpegPath, outputPath, 200, 0.1, 0.9); bed < pinned-20 {
		t.Fatalf("bed peaks %.1f dBTP, want the deleted jingle still played", bed)
	}
}

// A full-scale jingle still leaves loudnorm a mix below 0 LUFS to measure.
func TestService_CreateBulletinTakesFullScaleJingle(t *testing.T) {
	t.Parallel()
	_, _, seconds := renderBulletin(t, []float64{3}, repository.BulletinMix{MixPoint: 1}, "sine=frequency=3400:duration=6,volume=18dB")
	assertSeconds(t, seconds, 4)
}
