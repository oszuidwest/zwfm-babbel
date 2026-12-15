package audio

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
)

// at is a block from start to end seconds.
func at(start, end float64) block { return block{start: frames(start), end: frames(end)} }

func TestLayout(t *testing.T) {
	f := func(s float64) *float64 { return &s }
	// file is a file block of length seconds after offset seconds.
	type file struct{ length, offset float64 }
	files := func(fs ...file) (Plan, []float64) {
		var plan Plan
		var lengths []float64
		for _, b := range fs {
			plan.Blocks = append(plan.Blocks, Block{Path: "f.wav", Offset: b.offset})
			lengths = append(lengths, b.length)
		}
		return plan, lengths
	}
	// story is one 4 s story under a bed that leads in by 1 s, so the bed
	// starts at zero and its window is 5 s.
	story := func(bed Bed, bedLength float64) (Plan, []float64, float64) {
		plan, lengths := files(file{length: 4})
		bed.LeadIn = 1
		plan.Bed = &bed
		return plan, lengths, bedLength
	}
	underBed := []block{at(1, 5)}
	backtime := Bed{End: models.BedEndBacktime, Loop: true, LoopStart: f(1), LoopEnd: f(2)}

	tests := []struct {
		name      string
		plan      Plan
		lengths   []float64
		bedLength float64
		want      timeline
		wantErr   string
	}{{
		name: "offsets, an overlap and a final gap",
		plan: Plan{Blocks: []Block{{Path: "a"}, {Path: "b", Offset: -0.5}, {Path: "c", Offset: 0.3}, {Gap: 0.5}}},
		// The caller passes a gap's own length.
		lengths: []float64{2, 2, 1, 0.5},
		want:    timeline{blocks: []block{at(0, 2), at(1.5, 3.5), at(3.8, 4.8), at(4.8, 5.3)}, end: frames(5.3)},
	}, {
		name:    "a block before zero without a bed",
		plan:    Plan{Blocks: []Block{{Path: "a", Offset: -1}}},
		lengths: []float64{2},
		wantErr: "block 1 starts 1.000 s before the bulletin",
	}, {
		// The intro overlaps the opener's last second; a 3 s lead-in before it
		// moves everything 1 s later.
		name: "lead-in before zero moves every block",
		plan: func() Plan {
			plan, _ := files(file{length: 3}, file{length: 1, offset: -1}, file{length: 2, offset: 0.5})
			plan.Bed = &Bed{First: 1, Last: 2, LeadIn: 3, End: models.BedEndCut}
			return plan
		}(),
		lengths:   []float64{3, 1, 2},
		bedLength: 10,
		want: timeline{blocks: []block{at(1, 4), at(3, 4), at(4.5, 6.5)},
			bed: &bed{fadeFrom: frames(6.5), end: frames(6.5)}, end: frames(6.5)},
	}, {
		name: "bed starting after an opener",
		plan: func() Plan {
			plan, _ := files(file{length: 3}, file{length: 2})
			plan.Bed = &Bed{First: 1, Last: 1, LeadIn: 1, End: models.BedEndFade, FadeSeconds: 1}
			return plan
		}(),
		lengths:   []float64{3, 2},
		bedLength: 10,
		want: timeline{blocks: []block{at(0, 3), at(3, 5)},
			bed: &bed{start: frames(2), fadeFrom: frames(3), end: frames(4)}, end: frames(6)},
	}, {
		name: "one-shot fade shortened to the audio left",
		want: timeline{blocks: underBed, bed: &bed{fadeFrom: frames(5), end: frames(5.5)}, end: frames(5.5)},
	}, {
		name: "one-shot bed ended before the anchor adds no tail",
		want: timeline{blocks: underBed, bed: &bed{fadeFrom: frames(5), end: frames(3)}, end: frames(5)},
	}, {
		name: "looped fade",
		want: timeline{blocks: underBed, bed: &bed{loopFrom: frames(1), loopLen: frames(1), fadeFrom: frames(5), end: frames(7)}, end: frames(7)},
	}, {
		name: "loop without loop cues plays once",
		want: timeline{blocks: underBed, bed: &bed{fadeFrom: frames(5), end: frames(3)}, end: frames(5)},
	}, {
		name: "backtime repeats the loop",
		want: timeline{blocks: underBed, bed: &bed{loopFrom: frames(1), loopLen: frames(1), body: frames(3), ending: frames(2),
			fadeFrom: frames(5), end: frames(5)}, end: frames(5)},
	}, {
		name: "one-shot backtime uses part of the loop once",
		want: timeline{blocks: underBed, bed: &bed{loopFrom: frames(1), loopLen: frames(3), body: frames(2.5), ending: frames(4),
			fadeFrom: frames(5), end: frames(5)}, end: frames(5)},
	}, {
		name: "backtime with no room for the loop",
		want: timeline{blocks: underBed, bed: &bed{loopFrom: frames(1), ending: frames(2), fadeFrom: frames(5), end: frames(5)}, end: frames(5)},
	}, {
		name:    "backtime of a loop to the end of the file",
		wantErr: "bed cannot backtime: it has no recorded ending after the loop end",
	}, {
		name:    "backtime of a loop to the end of the file in stored milliseconds",
		wantErr: "bed cannot backtime: it has no recorded ending after the loop end",
	}, {
		name:    "backtime window shorter than head and ending",
		wantErr: "bed cannot backtime: the 5.000 s window cannot hold the 1.000 s head and the 5.000 s ending",
	}, {
		name:    "one-shot backtime loop too short",
		wantErr: "bed cannot backtime: the 1.000 s loop region plays once and cannot fill 3.000 s",
	}, {
		name:    "too many inputs",
		plan:    Plan{Blocks: slices.Repeat([]Block{{Path: "f.wav"}}, maxBulletinInputs+1)},
		lengths: make([]float64, maxBulletinInputs+1),
		wantErr: "exceeds",
	}, {
		name:    "a gap too long for frames",
		plan:    Plan{Blocks: []Block{{Path: "a"}, {Gap: 2e14}}},
		lengths: []float64{1, 0},
		wantErr: "exceeds",
	}, {
		name:    "too long",
		plan:    Plan{Blocks: []Block{{Path: "a"}, {Gap: maxBulletinSeconds}}},
		lengths: []float64{1, maxBulletinSeconds},
		wantErr: "exceeds",
	}}
	beds := map[string]func() (Plan, []float64, float64){
		"one-shot fade shortened to the audio left": func() (Plan, []float64, float64) {
			return story(Bed{End: models.BedEndFade, FadeSeconds: 2}, 5.5)
		},
		"one-shot bed ended before the anchor adds no tail": func() (Plan, []float64, float64) {
			return story(Bed{End: models.BedEndFade, FadeSeconds: 2}, 3)
		},
		"looped fade": func() (Plan, []float64, float64) {
			return story(Bed{End: models.BedEndFade, FadeSeconds: 2, Loop: true, LoopStart: f(1), LoopEnd: f(2)}, 2.5)
		},
		"loop without loop cues plays once": func() (Plan, []float64, float64) {
			return story(Bed{End: models.BedEndCut, Loop: true}, 3)
		},
		"backtime repeats the loop": func() (Plan, []float64, float64) { return story(backtime, 3) },
		"one-shot backtime uses part of the loop once": func() (Plan, []float64, float64) {
			return story(Bed{End: models.BedEndBacktime, LoopStart: f(1), LoopEnd: f(4)}, 5.5)
		},
		"backtime with no room for the loop": func() (Plan, []float64, float64) {
			return story(backtime, 6)
		},
		"backtime of a loop to the end of the file": func() (Plan, []float64, float64) { return story(backtime, 2) },
		"backtime of a loop to the end of the file in stored milliseconds": func() (Plan, []float64, float64) {
			return story(backtime, 2.0004)
		},
		"backtime window shorter than head and ending": func() (Plan, []float64, float64) {
			return story(backtime, 7)
		},
		"one-shot backtime loop too short": func() (Plan, []float64, float64) {
			b := backtime
			b.Loop = false
			return story(b, 3)
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if bed, ok := beds[tt.name]; ok {
				tt.plan, tt.lengths, tt.bedLength = bed()
			}
			lengths := make([]int64, len(tt.lengths))
			for i, s := range tt.lengths {
				lengths[i] = frames(s)
			}
			got, err := layout(tt.plan, lengths, frames(tt.bedLength))
			if tt.wantErr != "" {
				_, backtime := errors.AsType[*BacktimeError](err)
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || backtime != strings.HasPrefix(tt.wantErr, "bed cannot backtime") {
					t.Fatalf("layout error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("layout: %v", err)
			}
			for i := range got.blocks {
				got.blocks[i].path = ""
			}
			if got.bed != nil {
				got.bed.path = ""
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("timeline = %+v, bed %+v; want %+v, bed %+v", got, got.bed, tt.want, tt.want.bed)
			}
		})
	}
}

// renderStories renders mono 3 kHz stories of storySeconds, 0.5 s apart,
// under a stereo bed made from the FFmpeg filter graph bedSource and placed
// by bed, which anchors on all stories, and returns the FFmpeg path, the
// bulletin path and its length.
func renderStories(t *testing.T, storySeconds []float64, bed Bed, bedSource string) (string, string, float64) {
	t.Helper()
	svc, ffmpegPath := newFFmpegService(t)
	dir := t.TempDir()
	var plan Plan
	for i, seconds := range storySeconds {
		path := filepath.Join(dir, fmt.Sprintf("story_%d.wav", i))
		runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", fmt.Sprintf("sine=frequency=3000:duration=%g", seconds),
			"-ar", "48000", "-ac", "1", "-y", path)
		plan.Blocks = append(plan.Blocks, Block{Path: path, Speech: true, Offset: min(float64(i), 1) * 0.5})
	}
	bed.Path, bed.Last = filepath.Join(dir, "bed.wav"), len(storySeconds)-1
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", bedSource, "-ar", "48000", "-ac", "2", "-y", bed.Path)
	plan.Bed = &bed
	outputPath := filepath.Join(t.TempDir(), "bulletin.wav")

	// Without ffprobe, every length has to come from a WAV header.
	ffprobePath := svc.config.Audio.FFprobePath
	svc.config.Audio.FFprobePath = ""
	seconds, err := svc.CreateBulletin(t.Context(), plan, outputPath)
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

// assertQuiet fails when the tone of frequency Hz between start and end
// seconds is within 20 dB of loud.
func assertQuiet(t *testing.T, ffmpegPath, path string, frequency int, start, end float64, loud loudnormStats) {
	t.Helper()
	if peak := tonePeak(t, ffmpegPath, path, frequency, start, end); !peak.silent() && peak.TruePeak > loud.TruePeak-20 {
		t.Fatalf("%d Hz peaks %.1f dBTP between %g s and %g s against %.1f dBTP, want it quiet",
			frequency, peak.TruePeak, start, end, loud.TruePeak)
	}
}

// Without a loop, the fade is shortened to the bed that is left.
func TestService_CreateBulletinFadeWithoutLoopUsesTheRestOfTheBed(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderStories(t, []float64{4},
		Bed{LeadIn: 1, End: models.BedEndFade, FadeSeconds: 5}, "sine=frequency=200:duration=8")
	assertSeconds(t, seconds, 8)
	if peak := bedPeak(t, ffmpegPath, path, 5.5, 6.5); peak.silent() {
		t.Fatal("bed is silent in the tail, want it to fade out over the rest of the bed")
	}
}

// The fade starts at the real end of the speech, so the bed does not fade
// under the voice.
func TestService_CreateBulletinFadesAfterRealSpeech(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderStories(t, []float64{2},
		Bed{LeadIn: 1, End: models.BedEndFade, FadeSeconds: 2, Loop: true, LoopStart: new(1.0), LoopEnd: new(1.5)},
		"sine=frequency=200:duration=1.5")
	assertSeconds(t, seconds, 5)
	during := bedPeak(t, ffmpegPath, path, 2, 2.9)
	tail := bedPeak(t, ffmpegPath, path, 3.1, 3.5)
	if during.silent() || tail.silent() {
		t.Fatalf("bed peaks %.1f dBTP under the story and %.1f dBTP in the tail, want it audible in both",
			during.TruePeak, tail.TruePeak)
	}
	assertQuiet(t, ffmpegPath, path, 200, 4.95, 5, tail)
}

// A cut loop repeats the bed from the loop start, so the sting before the
// voice starts is heard once, and stops with the speech.
func TestService_CreateBulletinCutLoopsFromLoopStart(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderStories(t, []float64{5},
		Bed{LeadIn: 1, End: models.BedEndCut, Loop: true, LoopStart: new(1.0), LoopEnd: new(2.0)},
		// A 1 s sting at 1 kHz, then 1 s of 200 Hz bed.
		"sine=frequency=1000:duration=1[sting];sine=frequency=200:duration=1[bed];[sting][bed]concat=n=2:v=0:a=1")
	assertSeconds(t, seconds, 6)
	head := tonePeak(t, ffmpegPath, path, 1000, 0.1, 0.9)
	if head.silent() {
		t.Fatal("sting is silent before the loop start")
	}
	assertQuiet(t, ffmpegPath, path, 1000, 2, 5.5, head)
	early := bedPeak(t, ffmpegPath, path, 1.2, 1.8)
	if late := bedPeak(t, ffmpegPath, path, 4.5, 5.5); late.TruePeak < early.TruePeak-6 {
		t.Fatalf("bed peaks %.1f dBTP at the end against %.1f dBTP early, want the loop to carry it under the whole story",
			late.TruePeak, early.TruePeak)
	}
}

// Backtime plays the head, repeats the loop and ends the recorded ending
// with the speech.
func TestService_CreateBulletinBacktimesTheEnding(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderStories(t, []float64{4},
		Bed{LeadIn: 1, End: models.BedEndBacktime, Loop: true, LoopStart: new(1.0), LoopEnd: new(2.0)},
		// A 1 s 1 kHz head, a 1 s 200 Hz loop and a 1 s 600 Hz ending.
		"sine=f=1000:d=1[head];sine=f=200:d=1[loop];sine=f=600:d=1[end];[head][loop][end]concat=n=3:v=0:a=1")
	assertSeconds(t, seconds, 5)
	head := tonePeak(t, ffmpegPath, path, 1000, 0.1, 0.9)
	ending := tonePeak(t, ffmpegPath, path, 600, 4.1, 4.9)
	loop := bedPeak(t, ffmpegPath, path, 2.1, 3.9)
	if head.silent() || ending.silent() || loop.silent() {
		t.Fatalf("head %.1f, loop %.1f, ending %.1f dBTP; want all audible", head.TruePeak, loop.TruePeak, ending.TruePeak)
	}
	assertQuiet(t, ffmpegPath, path, 600, 0.1, 3.9, ending)
	assertQuiet(t, ffmpegPath, path, 200, 4.1, 4.9, loop)
}

// The speech starts at the lead-in with pauses between the stories, and
// keeps its level when a one-shot bed ends under it.
func TestService_CreateBulletinPlacesSpeech(t *testing.T) {
	t.Parallel()
	ffmpegPath, path, seconds := renderStories(t, []float64{2, 2}, Bed{LeadIn: 1, End: models.BedEndCut}, "sine=frequency=200:duration=2.5")
	assertSeconds(t, seconds, 5.5)
	under := tonePeak(t, ffmpegPath, path, 3000, 1.5, 2.3).TruePeak
	after := tonePeak(t, ffmpegPath, path, 3000, 3.7, 5.3).TruePeak
	if math.IsInf(under, -1) {
		t.Fatal("speech is silent under the bed")
	}
	for _, quiet := range [][2]float64{{0.1, 0.9}, {3.1, 3.4}} {
		if peak := tonePeak(t, ffmpegPath, path, 3000, quiet[0], quiet[1]).TruePeak; peak > under-30 {
			t.Errorf("speech peaks %.1f dBTP between %g s and %g s, want silence before the lead-in ends and in the pause", peak, quiet[0], quiet[1])
		}
	}
	if math.Abs(after-under) > 0.5 {
		t.Fatalf("speech peaks %.1f dBTP under the bed and %.1f dBTP after it, want the same level", under, after)
	}
}

// A bulletin plays the files pinned before measuring, even when an upload
// replaces a story or a removal deletes the bed before it renders.
func TestService_CreateBulletinPlaysPinnedFiles(t *testing.T) {
	t.Parallel()
	svc, ffmpegPath := newFFmpegService(t)
	storage, dir := t.TempDir(), t.TempDir()
	storyPath, bedPath := filepath.Join(storage, "story.wav"), filepath.Join(storage, "bed.wav")
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", "sine=frequency=1000:duration=2", "-ar", "48000", "-ac", "1", "-y", storyPath)
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", "sine=frequency=200:duration=4", "-ar", "48000", "-ac", "2", "-y", bedPath)
	pinnedStory, err := Pin(dir, storyPath)
	if err != nil {
		t.Fatal(err)
	}
	pinnedBed, err := Pin(dir, bedPath)
	if err != nil {
		t.Fatal(err)
	}

	replacement := filepath.Join(t.TempDir(), "story.wav")
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", "sine=frequency=3000:duration=1", "-ar", "48000", "-ac", "1", "-y", replacement)
	if err := os.Rename(replacement, storyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(bedPath); err != nil {
		t.Fatal(err)
	}

	outputPath := filepath.Join(t.TempDir(), "bulletin.wav")
	seconds, err := svc.CreateBulletin(t.Context(), Plan{
		Blocks: []Block{{Path: pinnedStory, Speech: true}},
		Bed:    &Bed{Path: pinnedBed, LeadIn: 1, End: models.BedEndCut},
	}, outputPath)
	if err != nil {
		t.Fatalf("CreateBulletin: %v", err)
	}
	assertSeconds(t, seconds, 3)
	pinned := tonePeak(t, ffmpegPath, outputPath, 1000, 1.1, 2.9)
	if pinned.silent() {
		t.Fatal("the pinned story is silent")
	}
	assertQuiet(t, ffmpegPath, outputPath, 3000, 1.1, 2.9, pinned)
	if bed := bedPeak(t, ffmpegPath, outputPath, 0.1, 0.9).TruePeak; bed < pinned.TruePeak-20 {
		t.Fatalf("bed peaks %.1f dBTP, want the deleted bed still played", bed)
	}
}

// A full-scale bed still leaves loudnorm a mix below 0 LUFS to measure.
func TestService_CreateBulletinTakesFullScaleBed(t *testing.T) {
	t.Parallel()
	_, _, seconds := renderStories(t, []float64{3}, Bed{LeadIn: 1, End: models.BedEndCut}, "sine=frequency=3400:duration=6,volume=18dB")
	assertSeconds(t, seconds, 4)
}

// A stereo sound block overlapping speech plays only from its start to its
// end, and both keep their solo levels where they overlap.
func TestService_CreateBulletinOverlapsASoundBlock(t *testing.T) {
	t.Parallel()
	svc, ffmpeg := newFFmpegService(t)
	dir := t.TempDir()
	speech, sound := filepath.Join(dir, "speech.wav"), filepath.Join(dir, "sound.wav")
	runFFmpeg(t, ffmpeg, "-f", "lavfi", "-i", "sine=f=1000:r=48000:d=2", "-ac", "1", speech)
	runFFmpeg(t, ffmpeg, "-f", "lavfi", "-i", "sine=f=3000:r=48000:d=2", "-ac", "2", sound)
	path := filepath.Join(dir, "bulletin.wav")
	seconds, err := svc.CreateBulletin(t.Context(), Plan{Blocks: []Block{
		{Path: speech, Speech: true}, {Path: sound, Offset: -1},
	}}, path)
	if err != nil {
		t.Fatal(err)
	}
	assertSeconds(t, seconds, 3)
	for _, marker := range []struct {
		hz                  int
		soloStart, offStart float64
	}{{1000, 0.1, 2.1}, {3000, 2.1, 0.1}} {
		solo := tonePeak(t, ffmpeg, path, marker.hz, marker.soloStart, marker.soloStart+0.8)
		both := tonePeak(t, ffmpeg, path, marker.hz, 1.1, 1.9)
		if solo.silent() || both.silent() || math.Abs(solo.TruePeak-both.TruePeak) > 0.5 {
			t.Errorf("%d Hz peaks %.1f dBTP solo and %.1f dBTP during overlap", marker.hz, solo.TruePeak, both.TruePeak)
		}
		assertQuiet(t, ffmpeg, path, marker.hz, marker.offStart, marker.offStart+0.8, solo)
	}
}
