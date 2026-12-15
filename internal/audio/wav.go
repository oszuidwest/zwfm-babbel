package audio

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// errWAVHeader marks a file whose length cannot be read from its header.
var errWAVHeader = errors.New("unsupported WAV header")

// wavLength returns the length in seconds of a WAV file Babbel wrote, read
// from its header instead of an ffprobe run, which matters under the
// generation lock. A header it does not recognise falls back to ffprobe.
func (s *Service) wavLength(ctx context.Context, path string) (float64, error) {
	seconds, err := wavDuration(path)
	if err == nil {
		return seconds, nil
	}
	logger.Debug("Reading the length from ffprobe", "path", path, "reason", err)
	return s.Duration(ctx, path)
}

// WAVDuration reads the duration of a WAV that Babbel wrote from its header,
// in seconds.
func WAVDuration(path string) (float64, error) { return wavDuration(path) }

// wavDuration reads the duration of a plain integer PCM WAV with a final data chunk.
func wavDuration(path string) (float64, error) {
	f, err := os.Open(path) // #nosec G304 - path is an audio file Babbel wrote
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}

	var riff [12]byte
	if _, err := f.ReadAt(riff[:], 0); err != nil || string(riff[0:4]) != "RIFF" || string(riff[8:12]) != "WAVE" {
		return 0, fmt.Errorf("%w: not a RIFF WAVE file", errWAVHeader)
	}

	var sampleRate uint32
	var blockAlign uint16
	// Every chunk moves the offset forward, so a read past the end ends the walk.
	for offset := int64(len(riff)); ; {
		var header [8]byte
		if _, err := f.ReadAt(header[:], offset); err != nil {
			return 0, fmt.Errorf("%w: no data chunk: %w", errWAVHeader, err)
		}
		size := int64(binary.LittleEndian.Uint32(header[4:8]))
		body := offset + int64(len(header))

		switch string(header[0:4]) {
		case "fmt ":
			if sampleRate, blockAlign, err = readWAVFormat(f, body, size); err != nil {
				return 0, err
			}
		case "data":
			if blockAlign == 0 {
				return 0, fmt.Errorf("%w: data without a usable fmt chunk", errWAVHeader)
			}
			// Babbel's FFmpeg output ends with a nonempty data chunk.
			if size == 0 || body+size != info.Size() {
				return 0, fmt.Errorf("%w: data chunk of %d bytes in a %d byte file", errWAVHeader, size, info.Size())
			}
			return float64(size/int64(blockAlign)) / float64(sampleRate), nil
		}
		// Chunks are padded to an even length.
		offset = body + size + size%2
	}
}

// readWAVFormat reads the sample rate and frame size from the fmt chunk at
// offset and refuses anything but integer PCM in the plain form.
func readWAVFormat(f *os.File, offset, size int64) (uint32, uint16, error) {
	var format [16]byte
	if size < int64(len(format)) {
		return 0, 0, fmt.Errorf("%w: fmt chunk of %d bytes", errWAVHeader, size)
	}
	if _, err := f.ReadAt(format[:], offset); err != nil {
		return 0, 0, fmt.Errorf("%w: fmt chunk: %w", errWAVHeader, err)
	}
	tag := binary.LittleEndian.Uint16(format[0:2])
	rate := binary.LittleEndian.Uint32(format[4:8])
	if tag != 1 || rate == 0 {
		return 0, 0, fmt.Errorf("%w: format %#04x at %d Hz", errWAVHeader, tag, rate)
	}
	return rate, binary.LittleEndian.Uint16(format[12:14]), nil
}
