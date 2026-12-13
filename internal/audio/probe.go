package audio

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// probeConcurrency bounds how many ffprobe processes one bulletin runs at once.
// The probes run under the station's generation lock, so they should finish
// quickly without flooding a small server with processes.
const probeConcurrency = 4

// probeDurations measures every path with at most limit probes running at
// once and returns the lengths in the order of paths. On failure it returns
// the index of the first failing path in that order, so which error is
// reported does not depend on scheduling.
func probeDurations(
	ctx context.Context,
	paths []string,
	limit int,
	probe func(context.Context, string) (float64, error),
) ([]float64, int, error) {
	seconds := make([]float64, len(paths))
	errs := make([]error, len(paths))
	slots := make(chan struct{}, max(1, limit))
	var wg sync.WaitGroup
	for i, path := range paths {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			seconds[i], errs[i] = probe(ctx, path)
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return nil, i, err
		}
	}
	return seconds, -1, nil
}

// WAV format tags Babbel's renders can carry.
const (
	wavFormatPCM        = 0x0001
	wavFormatFloat      = 0x0003
	wavFormatExtensible = 0xFFFE
)

// errWAVHeader marks a file whose length cannot be read from its header.
var errWAVHeader = errors.New("unsupported WAV header")

// wavDuration reads the length of an uncompressed RIFF WAV file from its
// header: the data size divided by the frame size and the sample rate. It
// refuses anything it cannot vouch for, such as RF64, compressed formats, or
// a data size larger than the file, so the caller can fall back to ffprobe.
func wavDuration(path string) (float64, error) {
	f, err := os.Open(path) // #nosec G304 - path is the bulletin Babbel just rendered
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}

	var riff [12]byte
	if _, err := io.ReadFull(f, riff[:]); err != nil {
		return 0, fmt.Errorf("%w: %w", errWAVHeader, err)
	}
	if string(riff[0:4]) != "RIFF" || string(riff[8:12]) != "WAVE" {
		return 0, fmt.Errorf("%w: not a RIFF WAVE file", errWAVHeader)
	}

	var sampleRate uint32
	var blockAlign uint16
	offset := int64(len(riff))
	// FFmpeg writes fmt, an optional LIST chunk and data; a few more chunks
	// are tolerated, an endless chain is not.
	for range 16 {
		var header [8]byte
		if _, err := f.ReadAt(header[:], offset); err != nil {
			return 0, fmt.Errorf("%w: no data chunk: %w", errWAVHeader, err)
		}
		id := string(header[0:4])
		size := int64(binary.LittleEndian.Uint32(header[4:8]))
		body := offset + int64(len(header))

		switch id {
		case "fmt ":
			if sampleRate, blockAlign, err = readWAVFormat(f, body, size); err != nil {
				return 0, err
			}
		case "data":
			if sampleRate == 0 || blockAlign == 0 {
				return 0, fmt.Errorf("%w: data before a usable fmt chunk", errWAVHeader)
			}
			if body+size > info.Size() {
				return 0, fmt.Errorf("%w: data chunk of %d bytes in a %d byte file", errWAVHeader, size, info.Size())
			}
			frames := size / int64(blockAlign)
			return float64(frames) / float64(sampleRate), nil
		}
		// Chunks are padded to an even length.
		offset = body + size + size%2
	}
	return 0, fmt.Errorf("%w: no data chunk", errWAVHeader)
}

// readWAVFormat reads the sample rate and frame size from the fmt chunk at
// offset, accepting integer PCM and float, plain or in the extensible form
// FFmpeg writes for more than two channels or more than 16 bits.
func readWAVFormat(f *os.File, offset, size int64) (uint32, uint16, error) {
	if size < 16 {
		return 0, 0, fmt.Errorf("%w: fmt chunk of %d bytes", errWAVHeader, size)
	}
	format := make([]byte, min(size, 40))
	if _, err := f.ReadAt(format, offset); err != nil {
		return 0, 0, fmt.Errorf("%w: fmt chunk: %w", errWAVHeader, err)
	}
	tag := binary.LittleEndian.Uint16(format[0:2])
	if tag == wavFormatExtensible {
		if len(format) < 26 {
			return 0, 0, fmt.Errorf("%w: extensible fmt chunk of %d bytes", errWAVHeader, size)
		}
		// The first two bytes of the sub-format GUID hold the real tag.
		tag = binary.LittleEndian.Uint16(format[24:26])
	}
	if tag != wavFormatPCM && tag != wavFormatFloat {
		return 0, 0, fmt.Errorf("%w: format tag %#04x", errWAVHeader, tag)
	}
	return binary.LittleEndian.Uint32(format[4:8]), binary.LittleEndian.Uint16(format[12:14]), nil
}
