package audio

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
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

// wavChunk is one RIFF chunk for hand-built headers.
type wavChunk struct {
	id   string
	body []byte
}

func writeWAV(t *testing.T, chunks ...wavChunk) string {
	t.Helper()
	var payload []byte
	for _, c := range chunks {
		payload = append(payload, c.id...)
		payload = binary.LittleEndian.AppendUint32(payload, uint32(len(c.body))) // #nosec G115 - test chunks are tiny
		payload = append(payload, c.body...)
		if len(c.body)%2 == 1 {
			payload = append(payload, 0)
		}
	}
	file := append([]byte("RIFF"), binary.LittleEndian.AppendUint32(nil, uint32(4+len(payload)))...) // #nosec G115 - test files are tiny
	file = append(file, "WAVE"...)
	file = append(file, payload...)
	path := filepath.Join(t.TempDir(), "test.wav")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fmtChunk(tag, channels uint16, rate uint32, bits uint16) wavChunk {
	align := channels * bits / 8
	b := binary.LittleEndian.AppendUint16(nil, tag)
	b = binary.LittleEndian.AppendUint16(b, channels)
	b = binary.LittleEndian.AppendUint32(b, rate)
	b = binary.LittleEndian.AppendUint32(b, rate*uint32(align))
	b = binary.LittleEndian.AppendUint16(b, align)
	b = binary.LittleEndian.AppendUint16(b, bits)
	return wavChunk{"fmt ", b}
}

// extensibleChunk is the 40-byte fmt chunk FFmpeg writes for more than two
// channels or more than 16 bits, with sub-format tag subTag.
func extensibleChunk(channels uint16, rate uint32, bits, subTag uint16) wavChunk {
	c := fmtChunk(wavFormatExtensible, channels, rate, bits)
	b := binary.LittleEndian.AppendUint16(c.body, 22)                         // cbSize
	b = binary.LittleEndian.AppendUint16(b, bits)                             // valid bits
	b = binary.LittleEndian.AppendUint32(b, 0)                                // channel mask
	b = binary.LittleEndian.AppendUint16(b, subTag)                           // GUID start
	b = append(b, 0, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71) // GUID rest
	return wavChunk{"fmt ", b}
}

func TestWAVDuration(t *testing.T) {
	stereo16 := fmtChunk(wavFormatPCM, 2, 48000, 16)
	tests := []struct {
		name   string
		chunks []wavChunk
		want   float64
	}{
		{"plain pcm", []wavChunk{stereo16, {"data", make([]byte, 48000*4)}}, 1},
		{"list chunk before data", []wavChunk{stereo16, {"LIST", []byte("INFOISFT\x0e\x00\x00\x00Lavf62.3.100\x00\x00")}, {"data", make([]byte, 24000*4)}}, 0.5},
		{"odd chunk padded", []wavChunk{stereo16, {"junk", []byte{1, 2, 3}}, {"data", make([]byte, 4800*4)}}, 0.1},
		{"extensible 24-bit 6 channels", []wavChunk{extensibleChunk(6, 48000, 24, wavFormatPCM), {"data", make([]byte, 48000*18)}}, 1},
		{"float", []wavChunk{fmtChunk(wavFormatFloat, 1, 44100, 32), {"data", make([]byte, 44100*4*2)}}, 2},
		{"partial frame ignored", []wavChunk{stereo16, {"data", make([]byte, 48000*4+3)}}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := wavDuration(writeWAV(t, tt.chunks...))
			if err != nil {
				t.Fatalf("wavDuration: %v", err)
			}
			if got != tt.want {
				t.Fatalf("wavDuration = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWAVDurationRefuses(t *testing.T) {
	stereo16 := fmtChunk(wavFormatPCM, 2, 48000, 16)
	truncated := writeWAV(t, stereo16, wavChunk{"data", make([]byte, 400)})
	raw, err := os.ReadFile(truncated) // #nosec G304 - path is test-generated
	if err != nil {
		t.Fatal(err)
	}
	// Claim more data than the file holds, as a streamed header does.
	binary.LittleEndian.PutUint32(raw[len(raw)-404:], 0xFFFFFFFF)
	// #nosec G703 - path is test-generated
	if err := os.WriteFile(truncated, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	rf64 := filepath.Join(t.TempDir(), "rf64.wav")
	if err := os.WriteFile(rf64, []byte("RF64\xff\xff\xff\xffWAVEds64"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := map[string]string{
		"compressed":       writeWAV(t, fmtChunk(0x0055, 2, 48000, 0), wavChunk{"data", make([]byte, 100)}),
		"extensible mp3":   writeWAV(t, extensibleChunk(2, 48000, 16, 0x0055), wavChunk{"data", make([]byte, 100)}),
		"data before fmt":  writeWAV(t, wavChunk{"data", make([]byte, 100)}, stereo16),
		"no data chunk":    writeWAV(t, stereo16),
		"short fmt":        writeWAV(t, wavChunk{"fmt ", make([]byte, 8)}, wavChunk{"data", make([]byte, 100)}),
		"data beyond file": truncated,
		"rf64":             rf64,
		"not wav":          writeAudioStubFile(t),
	}
	for name, path := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := wavDuration(path); !errors.Is(err, errWAVHeader) {
				t.Fatalf("wavDuration error = %v, want errWAVHeader", err)
			}
		})
	}
	if _, err := wavDuration(filepath.Join(t.TempDir(), "missing.wav")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file error = %v, want os.ErrNotExist", err)
	}
}

func writeAudioStubFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stub.wav")
	writeAudioStub(t, path)
	return path
}

// The header length agrees with ffprobe to within one sample on files FFmpeg
// writes, including the extensible header it uses for many channels.
func TestWAVDurationMatchesFFprobe(t *testing.T) {
	svc, ffmpegPath := newFFmpegService(t)
	cases := []struct {
		name string
		args []string
	}{
		{"stereo s16 48k", []string{"-ac", "2", "-ar", "48000", "-c:a", "pcm_s16le"}},
		{"mono s16 44.1k", []string{"-ac", "1", "-ar", "44100", "-c:a", "pcm_s16le"}},
		{"6 channels s24 extensible", []string{"-ac", "6", "-ar", "48000", "-c:a", "pcm_s24le"}},
		{"stereo f32 with metadata", []string{"-ac", "2", "-ar", "48000", "-c:a", "pcm_f32le", "-metadata", "title=Bulletin"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "out.wav")
			args := append([]string{"-f", "lavfi", "-i", "sine=frequency=440:duration=7.3217"}, tc.args...)
			runFFmpeg(t, ffmpegPath, append(args, "-y", path)...)

			got, err := wavDuration(path)
			if err != nil {
				t.Fatalf("wavDuration: %v", err)
			}
			want, err := svc.Duration(t.Context(), path)
			if err != nil {
				t.Fatalf("Duration: %v", err)
			}
			if math.Abs(got-want) > 1.0/44100 {
				t.Fatalf("header says %.6f s, ffprobe %.6f s", got, want)
			}
		})
	}
}

// A bulletin whose header the parser refuses still gets its length, from
// ffprobe.
func TestBulletinDurationFallsBackToFFprobe(t *testing.T) {
	svc, ffmpegPath := newFFmpegService(t)
	path := filepath.Join(t.TempDir(), "bulletin.wav")
	runFFmpeg(t, ffmpegPath, "-f", "lavfi", "-i", "sine=duration=2", "-c:a", "pcm_mulaw", "-y", path)
	if _, err := wavDuration(path); !errors.Is(err, errWAVHeader) {
		t.Fatalf("wavDuration error = %v, want errWAVHeader for mu-law", err)
	}

	got, err := svc.bulletinDuration(t.Context(), path)
	if err != nil {
		t.Fatalf("bulletinDuration: %v", err)
	}
	assertSeconds(t, got, 2)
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
