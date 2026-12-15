// Package audio provides audio processing services using FFmpeg.
package audio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// commandError preserves context errors so callers can recognize canceled
// commands, and marks input that FFmpeg could not decode as [ErrUndecodable].
func commandError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return errors.Join(ctxErr, err)
	}
	// FFmpeg exits with status 69 when more than two thirds of its decode
	// attempts fail.
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok && exitErr.ExitCode() == 69 {
		return fmt.Errorf("%w: %w", ErrUndecodable, err)
	}
	return err
}

const (
	loudnessNormalizationFilter = "loudnorm=I=-16:TP=-1:LRA=11"
	loudnessMeasurementFilter   = loudnessNormalizationFilter + ":print_format=json"
	// minStoryLoudnessLUFS is the minimum accepted story loudness.
	minStoryLoudnessLUFS = -50
	// monoDownmixFilter keeps both loudnorm passes on the same mono signal.
	monoDownmixFilter = "aformat=channel_layouts=mono"
	// minTrimmedStorySeconds is the shortest story audio accepted after
	// silence trimming; anything shorter is a click or a breath.
	minTrimmedStorySeconds = 0.1
)

// conversionTimeout bounds all passes of one story, TTS or jingle conversion.
// It must stay well below the cleanup sweeps' 24-hour processingMinAge.
var conversionTimeout = 3 * time.Minute

// ErrSilent indicates story audio below the usable loudness floor.
var ErrSilent = errors.New("audio is silent or too quiet")

// ErrUndecodable indicates input that ffprobe cannot open or parse, in which
// it finds no decodable audio frame, or most of whose packets FFmpeg cannot
// decode, such as a corrupt, empty or non-audio file.
var ErrUndecodable = errors.New("input is not decodable audio")

// BacktimeError reports a backtime bed that cannot end on its last anchor.
type BacktimeError struct{ Reason string }

// Error gives the reason, as in "bed cannot backtime: the 5.000 s window
// cannot hold the 1.000 s head and the 5.000 s ending".
func (e *BacktimeError) Error() string { return "bed cannot backtime: " + e.Reason }

// SilentError matches [ErrSilent] and names the loudness measurements. The
// audio service does not log the rejection: a silent upload is a client
// error, while silent TTS output is an upstream failure, so callers choose
// the level.
type SilentError struct {
	stats loudnormStats
}

// Error returns [ErrSilent]'s message with the measured loudness.
func (e *SilentError) Error() string {
	return fmt.Sprintf("%v (input_i %.2f, input_tp %.2f, input_lra %.2f, input_thresh %.2f)",
		ErrSilent, e.stats.Integrated, e.stats.TruePeak, e.stats.LRA, e.stats.Threshold)
}

// Unwrap returns [ErrSilent].
func (e *SilentError) Unwrap() error { return ErrSilent }

// loudnormStats carries first-pass measurements into the linear second pass.
type loudnormStats struct {
	Integrated   float64
	TruePeak     float64
	LRA          float64
	Threshold    float64
	TargetOffset float64
}

// silent reports whether loudnorm found no measurable peak.
func (l loudnormStats) silent() bool {
	return math.IsInf(l.TruePeak, -1)
}

// tooQuiet reports whether story audio is below the loudness floor.
// Below 400 ms or the -70 LUFS gate, integrated loudness is unavailable;
// the same threshold applies to true peak in dBTP.
func (l loudnormStats) tooQuiet() bool {
	if math.IsInf(l.Integrated, -1) {
		return l.TruePeak < minStoryLoudnessLUFS
	}
	return l.Integrated < minStoryLoudnessLUFS
}

// bulletinSampleRate is the sample rate of converted jingles and of the
// bulletin, which aloop counts its loop in.
const bulletinSampleRate = 48000

// Service runs FFmpeg operations using configured storage paths and binaries.
type Service struct {
	config *config.Config
}

// NewService returns an audio service using cfg.
func NewService(cfg *config.Config) *Service {
	return &Service{config: cfg}
}

// ConvertSoundToWAV converts a sound to stereo WAV without changing its level.
// It returns the output duration in seconds, and [ErrUndecodable] when the
// input is not decodable audio.
func (s *Service) ConvertSoundToWAV(ctx context.Context, inputPath, outputPath string) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, conversionTimeout)
	defer cancel()
	if err := s.probeAudio(ctx, inputPath); err != nil {
		return 0, err
	}
	if err := s.convertToWAV(ctx, inputPath, outputPath, Stereo, ""); err != nil {
		return 0, err
	}
	return s.wavLength(ctx, outputPath)
}

// ConvertStoryToWAV converts story audio to mono WAV, targeting -16 LUFS with
// a -1 dBTP ceiling, preserving dynamics when possible.
// Both passes use the trimmed audio when trimming is enabled.
// It returns the output duration in seconds.
//
// It returns [ErrUndecodable] when the input is not decodable audio, and a
// [SilentError] without leaving outputPath when the input is silent, below
// -50 LUFS (-50 dBTP when integrated loudness is unavailable), or shorter
// than 100 ms after trimming.
func (s *Service) ConvertStoryToWAV(ctx context.Context, inputPath, outputPath string) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, conversionTimeout)
	defer cancel()
	if err := s.probeAudio(ctx, inputPath); err != nil {
		return 0, err
	}
	prefix := monoDownmixFilter
	if t := s.config.Audio.TrimSilenceDB; t != nil {
		prefix += "," + silenceTrimFilter(*t)
	}
	stats, err := s.measureLoudnessWithArgs(ctx, "-i", inputPath, "-af", prefix+","+loudnessMeasurementFilter)
	if err != nil {
		return 0, err
	}

	if stats.tooQuiet() {
		return 0, &SilentError{stats: stats}
	}

	if err := s.convertToWAV(ctx, inputPath, outputPath, Mono, storyNormalizationFilter(prefix, stats)); err != nil {
		return 0, err
	}
	duration, err := s.wavLength(ctx, outputPath)
	if err != nil {
		return 0, err
	}
	if s.config.Audio.TrimSilenceDB != nil && duration < minTrimmedStorySeconds {
		if err := os.Remove(outputPath); err != nil {
			return 0, fmt.Errorf("remove trimmed story audio: %w", err)
		}
		return 0, &SilentError{stats: stats}
	}
	return duration, nil
}

// silenceTrimFilter removes leading silence, then trailing silence by running
// the same filter on the reversed audio. The RMS level over a 10 ms window is
// compared with thresholdDB. areverse holds all audio until the input ends,
// so the trim runs at 48 kHz: otherwise loudnorm can make FFmpeg run it at
// 192 kHz, which needs four times the sample memory. Doubles keep rounding
// error in the RMS sum small.
func silenceTrimFilter(thresholdDB float64) string {
	trim := fmt.Sprintf(
		"silenceremove=start_periods=1:start_duration=0:start_threshold=%.1fdB:detection=rms:window=0.01",
		thresholdDB)
	return "aformat=sample_fmts=dbl:sample_rates=48000," + trim + ",areverse," + trim + ",areverse"
}

// probeAudio reads until ffprobe decodes an audio frame, including codecs
// that need multiple packets. Cancellation stops probing; a separate timeout
// bounds malformed inputs even when the caller has no deadline.
func (s *Service) probeAudio(ctx context.Context, inputPath string) error {
	probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// #nosec G204 - FFprobePath is from config, inputPath is internally validated
	cmd := exec.CommandContext(probeCtx, s.config.Audio.FFprobePath,
		"-v", "error",
		"-select_streams", "a",
		"-show_entries", "frame=nb_samples,channels:frame_side_data=",
		"-of", "csv=p=0",
		inputPath,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("open ffprobe audio output: %w", err)
	}
	var stderr probeDiagnostic
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start ffprobe audio probe: %w", commandError(probeCtx, err))
	}
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		// Frame fields always precede side data. Disabling its entries keeps
		// values out, but FFprobe may still append an empty CSV field.
		fields := strings.Split(strings.TrimSpace(scanner.Text()), ",")
		if len(fields) >= 2 && positiveInt(fields[0]) && positiveInt(fields[1]) {
			cancel()
			_ = cmd.Wait() // The first frame is enough; reap the stopped probe.
			return ctx.Err()
		}
	}
	if err := scanner.Err(); err != nil {
		cancel()
		return fmt.Errorf("read ffprobe audio output: %w", errors.Join(err, cmd.Wait()))
	}
	err = cmd.Wait()
	if err == nil {
		return fmt.Errorf("%w: no decoded audio frame: %s", ErrUndecodable, bytes.TrimSpace(stderr.buf.Bytes()))
	}
	// ffprobe exits with status 1 when it cannot open or parse its input. A
	// canceled probe, a crash, or an input file the server cannot read is a
	// server failure.
	exitErr, ok := errors.AsType[*exec.ExitError](err)
	if ok && exitErr.ExitCode() == 1 && probeCtx.Err() == nil {
		// #nosec G304 - inputPath is internally validated
		if f, openErr := os.Open(inputPath); openErr == nil {
			_ = f.Close()
			return fmt.Errorf("%w: %s", ErrUndecodable, bytes.TrimSpace(stderr.buf.Bytes()))
		}
	}
	return fmt.Errorf("ffprobe failed to probe audio: %w", commandError(probeCtx, err))
}

// probeDiagnostic bounds stderr while continuing to drain the child process.
// The buffer is a named field: an embedded one would promote ReadFrom, which
// os/exec's io.Copy prefers over the bounded Write.
type probeDiagnostic struct{ buf bytes.Buffer }

func (b *probeDiagnostic) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := 32*1024 - b.buf.Len(); remaining > 0 {
		_, _ = b.buf.Write(p[:min(n, remaining)])
	}
	return n, nil
}

func positiveInt(value string) bool {
	n, err := strconv.Atoi(value)
	return err == nil && n > 0
}

func (s *Service) convertToWAV(
	ctx context.Context, inputPath, outputPath string, channels ChannelCount, audioFilter string,
) error {
	args := []string{"-i", inputPath}
	if audioFilter != "" {
		args = append(args, "-af", audioFilter)
	}
	args = append(args,
		"-ar", strconv.Itoa(bulletinSampleRate),
		"-ac", strconv.Itoa(int(channels)),
		"-acodec", "pcm_s16le",
		"-y", outputPath,
	)

	// #nosec G204 - FFmpegPath is from config, inputPath and outputPath are internally validated
	cmd := exec.CommandContext(ctx, s.config.Audio.FFmpegPath, args...)

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ffmpeg failed to convert audio: %w", commandError(ctx, err))
	}
	return nil
}

// measureLoudnessWithArgs measures loudness using caller-supplied FFmpeg arguments.
func (s *Service) measureLoudnessWithArgs(ctx context.Context, args ...string) (loudnormStats, error) {
	// #nosec G204 - FFmpegPath is from config and args are constructed internally
	cmd := exec.CommandContext(ctx, s.config.Audio.FFmpegPath, append(args, "-f", "null", "-")...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return loudnormStats{}, fmt.Errorf("ffmpeg failed to measure loudness: %w. output: %s", commandError(ctx, err), string(output))
	}

	return parseLoudnormStats(string(output))
}

// storyNormalizationFilter uses dynamic mode when integrated loudness is unavailable.
func storyNormalizationFilter(prefix string, stats loudnormStats) string {
	filter := prefix + "," + loudnessNormalizationFilter
	if math.IsInf(stats.Integrated, -1) {
		return filter
	}

	return filter + fmt.Sprintf(":measured_I=%.2f:measured_LRA=%.2f:measured_TP=%.2f:measured_thresh=%.2f:offset=%.2f",
		stats.Integrated, stats.LRA, stats.TruePeak, stats.Threshold, stats.TargetOffset)
}

// bulletinNormalizationFilter normalizes the stereo mix, bypassing silence.
// Without integrated loudness, or above the 0 LUFS that loudnorm accepts as
// measured_I, as a bed at +12 dB can be, dynamic mode limits true peak.
func bulletinNormalizationFilter(stats loudnormStats) string {
	if stats.silent() {
		return "anull"
	}
	if math.IsInf(stats.Integrated, -1) || stats.Integrated > 0 {
		return loudnessNormalizationFilter
	}

	return fmt.Sprintf("%s:measured_I=%.2f:measured_LRA=%.2f:measured_TP=%.2f:measured_thresh=%.2f:offset=%.2f:linear=true",
		loudnessNormalizationFilter, stats.Integrated, stats.LRA, stats.TruePeak, stats.Threshold, stats.TargetOffset)
}

func parseLoudnormStats(output string) (loudnormStats, error) {
	// Loudnorm's final object is flat; earlier braces can come from input tags.
	start := strings.LastIndex(output, "{")
	end := strings.LastIndex(output, "}")
	if start == -1 || end <= start {
		return loudnormStats{}, fmt.Errorf("failed to find loudnorm JSON stats in ffmpeg output")
	}

	var raw map[string]string
	if err := json.Unmarshal([]byte(output[start:end+1]), &raw); err != nil {
		return loudnormStats{}, fmt.Errorf("failed to parse loudnorm JSON stats: %w", err)
	}

	// ParseFloat accepts loudnorm's infinity values and rejects missing fields.
	var stats loudnormStats
	for _, field := range []struct {
		key string
		dst *float64
	}{
		{"input_i", &stats.Integrated},
		{"input_tp", &stats.TruePeak},
		{"input_lra", &stats.LRA},
		{"input_thresh", &stats.Threshold},
		{"target_offset", &stats.TargetOffset},
	} {
		value, err := strconv.ParseFloat(raw[field.key], 64)
		if err != nil {
			return loudnormStats{}, fmt.Errorf("loudnorm JSON stat %s=%q: %w", field.key, raw[field.key], err)
		}
		*field.dst = value
	}

	return stats, nil
}

// Duration retrieves the duration of an audio file in seconds using ffprobe.
func (s *Service) Duration(ctx context.Context, filePath string) (float64, error) {
	// #nosec G204 - ffprobe binary is from config, filePath is internally validated
	cmd := exec.CommandContext(ctx, s.config.Audio.FFprobePath,
		"-i", filePath,
		"-show_entries", "format=duration",
		"-v", "quiet",
		"-of", "csv=p=0",
	)

	output, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("ffprobe failed: %w", commandError(ctx, err))
	}

	var duration float64
	outputStr := strings.TrimSpace(string(output))
	if _, err := fmt.Sscanf(outputStr, "%f", &duration); err != nil {
		return 0, fmt.Errorf("failed to parse duration from output %q: %w", outputStr, err)
	}

	return duration, nil
}

// Bulletin input caps: every block with a file, each story included, and the
// bed is one FFmpeg input.
const (
	maxBulletinInputs  = models.MaxFormatElements + 1
	maxBulletinSeconds = 3600
)

// Block is one block of a bulletin plan: a pinned file, or Gap seconds of
// silence when Path is empty. Offset is the time from the preceding block's
// end; a negative offset overlaps it. Speech is mono and upmixed to stereo;
// any other file plays in stereo at its own level.
type Block struct {
	Path   string
	Speech bool
	Gap    float64
	Offset float64
}

// Bed is a pinned sound under the blocks First through Last (indices into
// Plan.Blocks). It starts LeadIn seconds before First, plays at Gain dB and
// ends after Last as End says: a cut, a fade over FadeSeconds, or a backtimed
// recorded ending from LoopEnd. Loop repeats LoopStart to LoopEnd.
type Bed struct {
	Path               string
	First, Last        int
	LeadIn, Gain       float64
	Loop               bool
	LoopStart, LoopEnd *float64
	End                string
	FadeSeconds        float64
}

// Plan is a bulletin's blocks in playback order and an optional bed.
type Plan struct {
	Blocks []Block
	Bed    *Bed
}

// CreateBulletin renders plan into outputPath and returns the length of the
// rendered file in seconds. The plan's files must be pinned (see [Pin]), so
// the lengths read here and both loudness passes see the same audio.
func (s *Service) CreateBulletin(ctx context.Context, plan Plan, outputPath string) (float64, error) {
	lengths := make([]int64, len(plan.Blocks))
	for i, b := range plan.Blocks {
		if b.Path == "" {
			lengths[i] = frames(b.Gap)
			continue
		}
		length, err := s.frameLength(ctx, b.Path)
		if err != nil {
			return 0, err
		}
		lengths[i] = length
	}
	var bedLength int64
	if plan.Bed != nil {
		length, err := s.frameLength(ctx, plan.Bed.Path)
		if err != nil {
			return 0, err
		}
		bedLength = length
	}
	t, err := layout(plan, lengths, bedLength)
	if err != nil {
		return 0, err
	}
	return s.renderBulletin(ctx, t, outputPath)
}

// timeline is a bulletin's plan in whole 48 kHz frames: the blocks in
// playback order, an optional bed, and the end.
type timeline struct {
	blocks []block
	bed    *bed
	end    int64
}

// block plays a file from frame start to frame end; a gap has no file.
type block struct {
	path       string
	speech     bool
	start, end int64
}

// bed plays its file from timeline frame start: the head before loopFrom
// once, then, when loopLen is positive, the loopLen frames from loopFrom
// repeated, for body frames when body is positive, then the file from frame
// ending on when ending is positive. It fades out from fadeFrom and stops at
// end, both counted from the bed's start.
type bed struct {
	path                                                  string
	start, loopFrom, loopLen, body, ending, fadeFrom, end int64
	gain                                                  float64
}

// frames converts seconds to whole bulletin frames.
func frames(seconds float64) int64 {
	return int64(math.Round(seconds * bulletinSampleRate))
}

// seconds converts bulletin frames to seconds.
func seconds(frames int64) float64 {
	return float64(frames) / bulletinSampleRate
}

// layout places plan's blocks, of lengths frames, and its bed, of bedLength
// frames, on the timeline. Each block starts at the preceding block's end
// plus its offset.
func layout(plan Plan, lengths []int64, bedLength int64) (timeline, error) {
	// Bounded seconds keep the frame arithmetic below from overflowing.
	var values []float64
	for _, b := range plan.Blocks {
		values = append(values, b.Offset, b.Gap)
	}
	if p := plan.Bed; p != nil {
		values = append(values, p.LeadIn, p.FadeSeconds)
	}
	for _, v := range values {
		if math.Abs(v) > maxBulletinSeconds {
			return timeline{}, fmt.Errorf("a time of %g s exceeds %d s", v, maxBulletinSeconds)
		}
	}
	var t timeline
	inputs := 0
	var previousEnd int64
	for i, b := range plan.Blocks {
		start := previousEnd + frames(b.Offset)
		previousEnd = start + lengths[i]
		t.blocks = append(t.blocks, block{path: b.Path, speech: b.Speech, start: start, end: previousEnd})
		if b.Path != "" {
			inputs++
		}
	}
	if plan.Bed != nil {
		b, err := placeBed(*plan.Bed, t.blocks, bedLength)
		if err != nil {
			return timeline{}, err
		}
		t.bed = &b
		t.end = b.start + b.end
		inputs++
	}
	for i, b := range t.blocks {
		if b.start < 0 {
			return timeline{}, fmt.Errorf("block %d starts %.3f s before the bulletin", i+1, seconds(-b.start))
		}
		t.end = max(t.end, b.end)
	}
	if inputs > maxBulletinInputs || t.end > maxBulletinSeconds*bulletinSampleRate {
		return timeline{}, fmt.Errorf("bulletin of %d inputs and %.3f s exceeds %d inputs or %d s",
			inputs, seconds(t.end), maxBulletinInputs, maxBulletinSeconds)
	}
	return t, nil
}

// placeBed starts the bed its lead-in before its first anchor, moving every
// block later when that is before zero, and ends it after its last anchor.
// A one-shot bed stops where its file ends.
func placeBed(p Bed, blocks []block, length int64) (bed, error) {
	start := blocks[p.First].start - frames(p.LeadIn)
	if start < 0 {
		for i := range blocks {
			blocks[i].start -= start
			blocks[i].end -= start
		}
		start = 0
	}
	window := blocks[p.Last].end - start
	b := bed{path: p.Path, start: start, gain: p.Gain, fadeFrom: window, end: window}
	var loopFrom, loopTo int64
	if p.LoopStart != nil && p.LoopEnd != nil {
		loopFrom, loopTo = frames(*p.LoopStart), frames(*p.LoopEnd)
	}

	if p.End == models.BedEndBacktime {
		if p.LoopEnd == nil {
			return bed{}, &BacktimeError{"it has no recorded ending after the loop end"}
		}
		return b.backtime(p.Loop, loopFrom, loopTo, length)
	}

	tail := int64(0)
	if p.End == models.BedEndFade {
		tail = frames(p.FadeSeconds)
	}
	if p.Loop && loopTo > loopFrom {
		b.loopFrom, b.loopLen = loopFrom, loopTo-loopFrom
	} else {
		// A one-shot fade uses the audio left and adds no silence.
		b.end = min(window, length)
		tail = min(tail, length-window)
	}
	if tail > 0 {
		b.end = window + tail
	}
	return b, nil
}

// backtime ends b with its file's recorded ending from loopTo, so its last
// frame lands on b's end, after the head before loopFrom and as much of the
// loop region as fits between: repeated when loop is set, at most once
// otherwise.
func (b bed) backtime(loop bool, loopFrom, loopTo, length int64) (bed, error) {
	ending, region := length-loopTo, loopTo-loopFrom
	fill := b.end - loopFrom - ending
	switch {
	// Cues are stored in milliseconds, so less is a loop to the end.
	case ending < bulletinSampleRate/1000:
		return bed{}, &BacktimeError{"it has no recorded ending after the loop end"}
	case fill < 0:
		return bed{}, &BacktimeError{fmt.Sprintf("the %.3f s window cannot hold the %.3f s head and the %.3f s ending",
			seconds(b.end), seconds(loopFrom), seconds(ending))}
	case fill > region && (!loop || region <= 0):
		return bed{}, &BacktimeError{fmt.Sprintf("the %.3f s loop region plays once and cannot fill %.3f s",
			seconds(region), seconds(fill))}
	}
	b.loopFrom, b.ending = loopFrom, loopTo
	if fill > 0 {
		b.loopLen, b.body = region, fill
	}
	return b, nil
}

// frameLength returns the length of the WAV file at path in bulletin frames.
func (s *Service) frameLength(ctx context.Context, path string) (int64, error) {
	seconds, err := s.wavLength(ctx, path)
	if err != nil {
		return 0, fmt.Errorf("probe %s: %w", path, err)
	}
	return frames(seconds), nil
}

// Pin hard-links path into dir and returns the link, so the bulletin keeps
// reading this version of the file when an upload replaces it or a removal
// deletes it. dir must be on the file's filesystem.
func Pin(dir, path string) (string, error) {
	pinned := filepath.Join(dir, filepath.Base(path))
	return pinned, os.Link(path, pinned)
}

// renderBulletin mixes plan into outputPath in two loudness passes over the
// same graph and returns the rendered length in seconds.
func (s *Service) renderBulletin(ctx context.Context, plan timeline, outputPath string) (float64, error) {
	inputs, filters := plan.graph()
	stats, err := s.measureLoudnessWithArgs(ctx, bulletinArgs(inputs, filters, loudnessMeasurementFilter)...)
	if err != nil {
		return 0, err
	}

	args := append(bulletinArgs(inputs, filters, bulletinNormalizationFilter(stats)),
		"-ac", strconv.Itoa(int(Stereo)),
		"-ar", strconv.Itoa(bulletinSampleRate),
		"-y", outputPath)

	if err := s.executeFFmpegCommand(ctx, args); err != nil {
		return 0, err
	}
	return s.wavLength(ctx, outputPath)
}

// graph returns the FFmpeg inputs and filters that produce the unnormalized
// [mixed] stream: every file block delayed to its start and the shaped bed,
// summed at their own levels and padded to the planned end.
func (t timeline) graph() (inputs, filters []string) {
	var mix strings.Builder
	for _, b := range t.blocks {
		if b.path == "" {
			continue
		}
		i := len(inputs) / 2
		inputs = append(inputs, "-i", b.path)
		upmix := ""
		if b.speech {
			upmix = "aformat=channel_layouts=stereo,"
		}
		filters = append(filters, fmt.Sprintf("[%d:a]%sadelay=%dS:all=1[block%d]", i, upmix, b.start, i))
		fmt.Fprintf(&mix, "[block%d]", i)
	}
	if b := t.bed; b != nil {
		source := fmt.Sprintf("[%d:a]", len(inputs)/2)
		inputs = append(inputs, "-i", b.path)
		var parts []string
		if b.loopFrom > 0 {
			parts = append(parts, fmt.Sprintf("atrim=end_sample=%d", b.loopFrom))
		}
		if b.loopLen > 0 {
			body := fmt.Sprintf("atrim=start_sample=%d,asetpts=PTS-STARTPTS,aloop=loop=-1:size=%d", b.loopFrom, b.loopLen)
			if b.body > 0 {
				body += fmt.Sprintf(",atrim=end_sample=%d", b.body)
			}
			parts = append(parts, body)
		}
		if b.ending > 0 {
			parts = append(parts, fmt.Sprintf("atrim=start_sample=%d,asetpts=PTS-STARTPTS", b.ending))
		}
		shaped := source
		switch len(parts) {
		case 0:
		case 1:
			shaped += parts[0] + ","
		default:
			split, joined := source+fmt.Sprintf("asplit=%d", len(parts)), ""
			for i, part := range parts {
				split += fmt.Sprintf("[bed_in%d]", i)
				filters = append(filters, fmt.Sprintf("[bed_in%d]%s[bed_part%d]", i, part, i))
				joined += fmt.Sprintf("[bed_part%d]", i)
			}
			filters = append(filters, split, fmt.Sprintf("%sconcat=n=%d:v=0:a=1[bed_joined]", joined, len(parts)))
			shaped = "[bed_joined]"
		}
		shaped += fmt.Sprintf("atrim=end_sample=%d", b.end)
		if b.end > b.fadeFrom {
			shaped += fmt.Sprintf(",afade=t=out:ss=%d:ns=%d", b.fadeFrom, b.end-b.fadeFrom)
		}
		if b.gain != 0 {
			shaped += fmt.Sprintf(",volume=%gdB", b.gain)
		}
		if b.start > 0 {
			shaped += fmt.Sprintf(",adelay=%dS:all=1", b.start)
		}
		filters = append(filters, shaped+"[bed]")
		mix.WriteString("[bed]")
	}
	// Halving the sum keeps a loud jingle's mix below the 0 LUFS that
	// loudnorm accepts as measured_I; the second pass restores the level.
	filters = append(filters, fmt.Sprintf("%samix=inputs=%d:normalize=0:duration=longest,volume=0.5,apad=whole_len=%d[mixed]",
		mix.String(), len(inputs)/2, t.end))
	return inputs, filters
}

// bulletinArgs completes the mix graph with outFilter on [mixed] so both
// loudnorm passes process exactly the same input graph.
func bulletinArgs(inputs, filters []string, outFilter string) []string {
	graph := strings.Join(filters, ";") + ";[mixed]" + outFilter + "[out]"
	return slices.Concat(inputs, []string{"-filter_complex", graph, "-map", "[out]"})
}

// executeFFmpegCommand captures stderr so failures retain FFmpeg diagnostics.
func (s *Service) executeFFmpegCommand(ctx context.Context, args []string) error {
	// #nosec G204 - FFmpegPath is from config, args are constructed internally
	cmd := exec.CommandContext(ctx, s.config.Audio.FFmpegPath, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	logger.Debug("Executing FFmpeg command", "binary", s.config.Audio.FFmpegPath, "args", strings.Join(args, " "))

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start ffmpeg: %w", err)
	}

	if err := cmd.Wait(); err != nil {
		logger.Debug("FFmpeg stderr output", "stderr", stderr.String())
		return fmt.Errorf("ffmpeg bulletin failed: %w. stderr: %s", commandError(ctx, err), stderr.String())
	}

	return nil
}
