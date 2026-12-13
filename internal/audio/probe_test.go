package audio

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

func TestProbeDurationsKeepsOrderAndBound(t *testing.T) {
	paths := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	var running, peak atomic.Int32
	probe := func(_ context.Context, path string) (float64, error) {
		now := running.Add(1)
		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		running.Add(-1)
		return float64(path[0] - 'a'), nil
	}

	got, failed, err := probeDurations(t.Context(), paths, 3, probe)
	if err != nil || failed != -1 {
		t.Fatalf("probeDurations: failed=%d err=%v", failed, err)
	}
	for i, seconds := range got {
		if seconds != float64(i) {
			t.Fatalf("length %d is %v, want %d: %v", i, seconds, i, got)
		}
	}
	if p := peak.Load(); p > 3 {
		t.Fatalf("%d probes ran at once, want at most 3", p)
	}
	if p := peak.Load(); p < 2 {
		t.Fatalf("probes did not overlap (peak %d)", p)
	}
}

// The reported failure is the first in playback order, even when a later
// file fails sooner.
func TestProbeDurationsReportsFirstFailureInOrder(t *testing.T) {
	errSlow, errFast := errors.New("slow failure"), errors.New("fast failure")
	probe := func(_ context.Context, path string) (float64, error) {
		switch path {
		case "b":
			time.Sleep(50 * time.Millisecond)
			return 0, errSlow
		case "d":
			return 0, errFast
		}
		return 1, nil
	}

	_, failed, err := probeDurations(t.Context(), []string{"a", "b", "c", "d"}, 4, probe)
	if failed != 1 || !errors.Is(err, errSlow) {
		t.Fatalf("failed=%d err=%v, want index 1 and the slow failure", failed, err)
	}
}

func TestProbeDurationsPassesContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	probe := func(ctx context.Context, _ string) (float64, error) { return 0, ctx.Err() }

	_, failed, err := probeDurations(ctx, []string{"a"}, 1, probe)
	if failed != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("failed=%d err=%v, want the canceled context", failed, err)
	}
}

// With a fade-out the jingle and every spoken file are probed; a failing
// spoken file is reported by path, a failing jingle as the jingle.
func TestShapeBedReportsProbeFailures(t *testing.T) {
	svc, ffmpegPath := newFFmpegService(t)
	svc.config.Audio.ProcessedPath = t.TempDir()
	voiceID := int64(1)
	station := &models.Station{ID: 1}
	jinglePath := utils.JinglePath(svc.config, station.ID, voiceID)
	good := utils.StoryPath(svc.config, 1)
	bad := utils.StoryPath(svc.config, 2)
	writeTone(t, ffmpegPath, good, 440, 1, 1)
	writeAudioStub(t, bad)
	jingle := JingleContext{VoiceID: &voiceID, BedFadeOut: 1}

	writeTone(t, ffmpegPath, jinglePath, 440, 5, 2)
	_, err := svc.shapeBed(t.Context(), station, jingle, []string{good, bad}, 0, 0)
	if err == nil || !strings.HasPrefix(err.Error(), "probe "+bad) {
		t.Fatalf("shapeBed error = %v, want it to name %s", err, bad)
	}

	writeAudioStub(t, jinglePath)
	_, err = svc.shapeBed(t.Context(), station, jingle, []string{good, bad}, 0, 0)
	if err == nil || !strings.HasPrefix(err.Error(), "probe jingle "+jinglePath) {
		t.Fatalf("shapeBed error = %v, want it to name the jingle", err)
	}
}
