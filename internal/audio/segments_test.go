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

// blocks lays out blocks from start and end seconds.
func blocks(seconds ...[2]float64) []block {
	var laid []block
	for _, s := range seconds {
		laid = append(laid, block{start: frames(s[0]), end: frames(s[1])})
	}
	return laid
}

func TestPlanBulletin(t *testing.T) {
	voiceID := int64(4)
	jingle := func(loop bool, fadeOut float64) repository.BulletinMix {
		return repository.BulletinMix{VoiceID: &voiceID, MixPoint: 2.5, JingleFile: "jingle.wav", IntroFile: "intro.wav",
			OutroFile: "outro.wav", BedLoop: loop, BedFadeOut: fadeOut}
	}
	// Stories of 1 s and 2 s with 0.5 s pauses after a 2.5 s mix point end at 6 s.
	stories := blocks([2]float64{2.5, 3.5}, [2]float64{4, 6})
	// oneShot is a bed without a loop that fades from the end of the stories
	// and stops at end seconds.
	oneShot := func(end float64) *bed { return &bed{fadeFrom: frames(6), end: frames(end)} }
	tests := []struct {
		name   string
		jingle repository.BulletinMix
		// files are the seconds of each station-voice part in the processed folder.
		files map[models.StationVoicePart]float64
		want  timeline
	}{{
		name:   "one-shot bed stops with the speech",
		jingle: jingle(false, 0),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 10},
		want:   timeline{blocks: stories, bed: oneShot(6), end: frames(6)},
	}, {
		name:   "intro and outro with a looped bed fading out",
		jingle: jingle(true, 4),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 4, models.PartIntro: 0.5, models.PartOutro: 1.5},
		want: timeline{
			blocks: blocks([2]float64{2.5, 3}, [2]float64{3.5, 4.5}, [2]float64{5, 7}, [2]float64{7.5, 9}),
			bed:    &bed{loopFrom: frames(2.5), loopLen: frames(1.5), fadeFrom: frames(9), end: frames(13)},
			end:    frames(13),
		},
	}, {
		name:   "fade shortened to the rest of a one-shot bed",
		jingle: jingle(false, 4),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 7},
		want:   timeline{blocks: stories, bed: oneShot(7), end: frames(7)},
	}, {
		name:   "no fade after a one-shot bed ended",
		jingle: jingle(false, 4),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 5},
		want:   timeline{blocks: stories, bed: oneShot(5), end: frames(6)},
	}, {
		name:   "no loop without audio after the mix point",
		jingle: jingle(true, 0),
		files:  map[models.StationVoicePart]float64{models.PartJingle: 2},
		want:   timeline{blocks: stories, bed: oneShot(2), end: frames(6)},
	}, {
		// The speech keeps its mix point without the jingle.
		name:   "missing station-voice files",
		jingle: jingle(true, 4),
		want:   timeline{blocks: stories, end: frames(6)},
	}, {
		name:   "no voice",
		jingle: repository.BulletinMix{},
		want:   timeline{blocks: blocks([2]float64{0, 1}, [2]float64{1.5, 3.5}), end: frames(3.5)},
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
			for i := range plan.blocks {
				plan.blocks[i].path = ""
			}
			if plan.bed != nil {
				plan.bed.path = ""
			}
			if !reflect.DeepEqual(plan, tt.want) {
				t.Fatalf("plan = %+v, bed %+v; want %+v, bed %+v", plan, plan.bed, tt.want, tt.want.bed)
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
		runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", fmt.Sprintf("sine=frequency=3000:sample_rate=48000:duration=%g", seconds),
			"-ac", "1", "-y", utils.StoryPath(svc.config, story.ID))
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
	// ffprobe prints six decimals, enough to tell 48 kHz frames apart.
	assertFrames(t, seconds, frames(probed))
	return ffmpegPath, outputPath, seconds
}

func assertFrames(t *testing.T, seconds float64, want int64) {
	t.Helper()
	if got := frames(seconds); got != want {
		t.Fatalf("bulletin is %d frames, want %d", got, want)
	}
}

// tonePeak measures the tone of frequency Hz between start and end seconds.
func tonePeak(t *testing.T, ffmpegPath, path string, frequency int, start, end float64) loudnormStats {
	t.Helper()
	band := fmt.Sprintf("bandpass=f=%d:t=q:w=30", frequency)
	return measureLoudness(t, ffmpegPath, path, fmt.Sprintf("atrim=start=%g:end=%g", start, end), band, band)
}

// bedPeak measures the 200 Hz bed between start and end seconds.
func bedPeak(t *testing.T, ffmpegPath, path string, start, end float64) loudnormStats {
	t.Helper()
	return tonePeak(t, ffmpegPath, path, 200, start, end)
}

// Without a loop, the tail is cut to the jingle that is left. The jingle is
// full scale, so loudnorm needs the halved mix, and its channels have opposite
// polarity, so a downmix of the bed would silence the tail.
func TestService_CreateBulletinFadeWithoutLoopUsesTheRestOfTheJingle(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderBulletin(t, []float64{4}, repository.BulletinMix{MixPoint: 1, BedFadeOut: 5},
		"sine=frequency=3400:duration=8,volume=18dB,pan=stereo|c0=c0|c1=-1*c0")
	assertFrames(t, seconds, frames(8))
	tail := tonePeak(t, ffmpegPath, path, 3400, 5.5, 6.5)
	end := tonePeak(t, ffmpegPath, path, 3400, 7.8, 8)
	if tail.silent() || end.TruePeak > tail.TruePeak-15 {
		t.Fatalf("bed peaks %.1f dBTP in the tail and %.1f dBTP at the end, want it faded", tail.TruePeak, end.TruePeak)
	}
}

// The fade starts at the real end of the speech, so the bed does not fade
// under the voice.
func TestService_CreateBulletinFadesAfterRealSpeech(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderBulletin(t, []float64{2}, repository.BulletinMix{MixPoint: 1, BedLoop: true, BedFadeOut: 2}, "sine=frequency=200:duration=1.5")
	assertFrames(t, seconds, frames(5))
	during := bedPeak(t, ffmpegPath, path, 2, 2.9)
	tail := bedPeak(t, ffmpegPath, path, 3.1, 3.5)
	// At 3.1 s the two-second linear fade is only 0.1 s in.
	if during.silent() || tail.TruePeak < during.TruePeak-3 {
		t.Fatalf("bed peaks %.1f dBTP under the story and %.1f dBTP at the start of the fade",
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
		// Equal-level tones: a 1 s sting at 1 kHz, then 1 s of 200 Hz bed.
		"sine=frequency=1000:duration=1[sting];sine=frequency=200:duration=1[bed];[sting][bed]concat=n=2:v=0:a=1")
	assertFrames(t, seconds, frames(6))
	head := tonePeak(t, ffmpegPath, path, 1000, 0.1, 0.9)
	later := tonePeak(t, ffmpegPath, path, 1000, 2, 5.5)
	if head.silent() {
		t.Fatal("sting is silent before the mix point")
	}
	if !later.silent() && later.TruePeak > head.TruePeak-20 {
		t.Fatalf("sting peaks %.1f dBTP under the speech against %.1f dBTP before it, want it played once",
			later.TruePeak, head.TruePeak)
	}
	if late := bedPeak(t, ffmpegPath, path, 4.5, 5.5); late.TruePeak < head.TruePeak-6 {
		t.Fatalf("bed peaks %.1f dBTP at the end against %.1f dBTP for the sting, want the loop to carry it under the whole story",
			late.TruePeak, head.TruePeak)
	}
}

// The speech starts at the mix point with pauses between the stories, and
// keeps its level when a one-shot bed ends under it.
func TestService_CreateBulletinPlacesSpeech(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderBulletin(t, []float64{2.0005, 2}, repository.BulletinMix{MixPoint: 1}, "sine=frequency=200:duration=2.5")
	assertFrames(t, seconds, frames(5.5005))
	under := tonePeak(t, ffmpegPath, path, 3000, 1.5, 2.3)
	after := tonePeak(t, ffmpegPath, path, 3000, 3.7, 5.3)
	if under.silent() {
		t.Fatal("speech is silent under the bed")
	}
	for _, quiet := range [][2]float64{{0.1, 0.9}, {3.1, 3.4}} {
		if peak := tonePeak(t, ffmpegPath, path, 3000, quiet[0], quiet[1]).TruePeak; peak > under.TruePeak-30 {
			t.Errorf("speech peaks %.1f dBTP between %g s and %g s, want silence before the mix point and in the pause", peak, quiet[0], quiet[1])
		}
	}
	if math.Abs(after.TruePeak-under.TruePeak) > 0.5 {
		t.Fatalf("speech peaks %.1f dBTP under the bed and %.1f dBTP after it, want the same level", under.TruePeak, after.TruePeak)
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
	// A long one-shot must stop with the story. Its silent tail isolates the story tone.
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", "sine=frequency=200:duration=1,apad=pad_dur=9", "-ar", "48000", "-ac", "2", "-y", jinglePath)

	plan, err := svc.planBulletin(t.Context(), t.TempDir(), &models.Station{ID: 1}, []repository.BulletinStoryData{{ID: 1}},
		repository.BulletinMix{VoiceID: &voiceID, MixPoint: 1, JingleFile: "jingle.wav"})
	if err != nil {
		t.Fatalf("planBulletin: %v", err)
	}
	replacement := filepath.Join(t.TempDir(), "story.wav")
	writeAudioStub(t, replacement, 2)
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
	assertFrames(t, seconds, frames(3))
	if level := measureLoudness(t, ffmpegPath, outputPath).Integrated; math.Abs(level+16) > 0.5 {
		t.Errorf("pinned bulletin measures %.2f LUFS, want -16 LUFS from both passes on the pinned files", level)
	}
	if story := tonePeak(t, ffmpegPath, outputPath, 1000, 1.1, 2.9); story.silent() {
		t.Fatal("the pinned story is silent")
	}
	if bed := bedPeak(t, ffmpegPath, outputPath, 0.1, 0.9); bed.silent() {
		t.Fatal("the deleted jingle is silent")
	}
}

// Each block is silent before its start and after its file ends, and both
// keep their solo levels where they overlap.
func TestService_RenderBulletinOverlapsBlocks(t *testing.T) {
	t.Parallel()
	svc, ffmpeg := newFFmpegService(t)
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first.wav"), filepath.Join(dir, "second.wav")
	runFFmpeg(t, ffmpeg, "-f", "lavfi", "-i", "sine=f=1000:r=48000:d=2", first)
	runFFmpeg(t, ffmpeg, "-f", "lavfi", "-i", "sine=f=3000:r=48000:d=2", second)
	plan := timeline{
		blocks: []block{{path: first, end: frames(2)}, {path: second, start: frames(1), end: frames(3)}},
		end:    frames(3) + 37, // Trailing silence after the second block.
	}
	path := filepath.Join(dir, "bulletin.wav")
	seconds, err := svc.renderBulletin(t.Context(), plan, path)
	if err != nil {
		t.Fatal(err)
	}
	assertFrames(t, seconds, plan.end)
	for _, marker := range []struct {
		hz                  int
		soloStart, offStart float64
	}{{1000, 0.1, 2.1}, {3000, 2.1, 0.1}} {
		solo := tonePeak(t, ffmpeg, path, marker.hz, marker.soloStart, marker.soloStart+0.8)
		both := tonePeak(t, ffmpeg, path, marker.hz, 1.1, 1.9)
		if solo.silent() || both.silent() || math.Abs(solo.TruePeak-both.TruePeak) > 0.5 {
			t.Errorf("%d Hz peaks %.1f dBTP solo and %.1f dBTP during overlap", marker.hz, solo.TruePeak, both.TruePeak)
		}
		if off := tonePeak(t, ffmpeg, path, marker.hz, marker.offStart, marker.offStart+0.8); !off.silent() && off.TruePeak > solo.TruePeak-30 {
			t.Errorf("%d Hz peaks %.1f dBTP outside its block, want silence", marker.hz, off.TruePeak)
		}
	}
}
