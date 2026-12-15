package audio

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
)

// A testutil.WAV fmt chunk ends and its data chunk starts at this offset.
const fixtureData = 36

func writeWAVFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.wav")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWAVDurationSkipsPaddedChunk(t *testing.T) {
	plain := testutil.WAV(1, 48000, 1)
	data := slices.Insert(plain, fixtureData, []byte("junk\x03\x00\x00\x00abc\x00")...)
	binary.LittleEndian.PutUint32(data[4:8], binary.LittleEndian.Uint32(data[4:8])+12) // the RIFF size covers the new chunk
	got, err := WAVDuration(writeWAVFile(t, data))
	if err != nil || got != 1.0/48000 {
		t.Fatalf("WAVDuration = %v, %v; want one sample at 48 kHz", got, err)
	}
}

func TestWAVDurationRefuses(t *testing.T) {
	plain := testutil.WAV(1, 48000, 100)
	patched := func(at int, b ...byte) []byte {
		data := slices.Clone(plain)
		copy(data[at:], b)
		return data
	}
	tests := map[string][]byte{
		"rf64":             patched(0, []byte("RF64")...),
		"not wave":         patched(8, []byte("AVI ")...),
		"compressed":       patched(20, 0x55),
		"zero rate":        patched(24, 0, 0, 0, 0),
		"short fmt":        patched(16, 15),
		"no fmt chunk":     slices.Concat(plain[:12], plain[fixtureData:]),
		"no data chunk":    plain[:fixtureData],
		"empty data":       testutil.WAV(1, 48000, 0),
		"data beyond file": plain[:len(plain)-2],
		"data not last":    slices.Concat(plain, []byte("junk\x00\x00\x00\x00")),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := WAVDuration(writeWAVFile(t, data)); !errors.Is(err, errWAVHeader) {
				t.Fatalf("WAVDuration error = %v, want errWAVHeader", err)
			}
		})
	}
}

func TestWAVLengthFallsBackToFFprobe(t *testing.T) {
	svc, _ := newFFmpegService(t)
	// Dropping one sample leaves exactly 1 ms of PCM at 48 kHz.
	data := testutil.WAV(1, 48000, 49)
	got, err := svc.wavLength(t.Context(), writeWAVFile(t, data[:len(data)-2]))
	if err != nil || got != 0.001 {
		t.Fatalf("wavLength = %v, %v; want 1 ms from ffprobe", got, err)
	}
}
