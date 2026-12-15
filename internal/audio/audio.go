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
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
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

// ConvertJingleToWAV converts a jingle to stereo WAV without changing its level.
// It returns [ErrUndecodable] when the input is not decodable audio.
func (s *Service) ConvertJingleToWAV(ctx context.Context, inputPath, outputPath string) error {
	ctx, cancel := context.WithTimeout(ctx, conversionTimeout)
	defer cancel()
	if err := s.probeAudio(ctx, inputPath); err != nil {
		return err
	}
	return s.convertToWAV(ctx, inputPath, outputPath, Stereo, "")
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
// Without integrated loudness, dynamic mode limits true peak.
func bulletinNormalizationFilter(stats loudnormStats) string {
	if stats.silent() {
		return "anull"
	}
	if math.IsInf(stats.Integrated, -1) {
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

// CreateBulletin mixes stories with the selected jingle into outputPath and
// returns the length of the rendered file in seconds, so stored story
// durations cannot make the recorded length wrong.
// Two-pass normalization preserves the stereo mix's voice-to-bed balance.
func (s *Service) CreateBulletin(
	ctx context.Context,
	station *models.Station,
	stories []repository.BulletinStoryData,
	jingle repository.BulletinMix,
	outputPath string,
) (float64, error) {
	if len(stories) == 0 {
		return 0, fmt.Errorf("no stories to create bulletin")
	}

	// The pinned inputs share the processed files' filesystem, which hard
	// links need, and the cleanup of abandoned processing directories.
	dir, err := os.MkdirTemp(s.config.Audio.ProcessedPath, "bulletin_*"+utils.ProcessingDirSuffix)
	if err != nil {
		return 0, fmt.Errorf("create bulletin input directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			logger.Error("Failed to remove bulletin input directory", "path", dir, "error", err)
		}
	}()

	plan, err := s.planBulletin(ctx, dir, station, stories, jingle)
	if err != nil {
		return 0, err
	}
	return s.renderBulletin(ctx, plan, outputPath)
}

// timeline is a bulletin's plan in whole 48 kHz frames: the spoken blocks in
// playback order, an optional bed that starts at frame zero, and the end.
type timeline struct {
	blocks []block
	bed    *bed
	end    int64
}

// block plays a file from frame start to frame end.
type block struct {
	path       string
	start, end int64
}

// bed plays its file's head once and, when loopLen is positive, repeats the
// loopLen frames from loopFrom. It fades out from fadeFrom and stops at end.
// The bed starts at frame zero, so loopFrom counts in the file and fadeFrom
// and end on the timeline alike.
type bed struct {
	path                             string
	loopFrom, loopLen, fadeFrom, end int64
}

// frames converts seconds to whole bulletin frames.
func frames(seconds float64) int64 {
	return int64(math.Round(seconds * bulletinSampleRate))
}

// planBulletin pins every input in dir and lays out the intro, the stories
// in playback order and the outro, with the station's pause between them,
// from the files' real lengths, since stored durations can be zero or stale.
// The speech starts at the jingle's mix point, also when the bulletin plays
// without the jingle. The jingle is the bed: a loop repeats it from the mix
// point, so whatever plays before the voice starts is heard once. The bed
// stops with the speech, or fades out after it; without a loop, the fade ends
// where the jingle ends, so a short jingle leaves no silence after the speech.
func (s *Service) planBulletin(
	ctx context.Context,
	dir string,
	station *models.Station,
	stories []repository.BulletinStoryData,
	jingle repository.BulletinMix,
) (timeline, error) {
	bedPath, introPath, outroPath := s.stationVoiceFiles(dir, station.ID, jingle)
	paths := make([]string, 0, len(stories)+2)
	if introPath != "" {
		paths = append(paths, introPath)
	}
	for _, story := range stories {
		path, err := pin(dir, utils.StoryPath(s.config, story.ID))
		if err != nil {
			return timeline{}, fmt.Errorf("pin story %d: %w", story.ID, err)
		}
		paths = append(paths, path)
	}
	if outroPath != "" {
		paths = append(paths, outroPath)
	}

	var plan timeline
	mix, pause := frames(max(0, jingle.MixPoint)), frames(max(0, station.PauseSeconds))
	for i, path := range paths {
		length, err := s.frameLength(ctx, path)
		if err != nil {
			return timeline{}, err
		}
		start := mix
		if i > 0 {
			start = plan.end + pause
		}
		plan.blocks = append(plan.blocks, block{path: path, start: start, end: start + length})
		plan.end = start + length
	}
	if bedPath == "" {
		return plan, nil
	}

	bedLength, err := s.frameLength(ctx, bedPath)
	if err != nil {
		return timeline{}, err
	}
	b := bed{path: bedPath, fadeFrom: plan.end, end: plan.end}
	tail := frames(max(0, jingle.BedFadeOut))
	if jingle.BedLoop && bedLength > mix {
		b.loopFrom, b.loopLen = mix, bedLength-mix
	} else {
		b.end = min(b.end, bedLength)
		tail = min(tail, bedLength-plan.end)
	}
	// Skip fade tails shorter than one millisecond, as 1.3.0 did.
	if tail >= bulletinSampleRate/1000 {
		b.end = plan.end + tail
		plan.end = b.end
	}
	plan.bed = &b
	return plan, nil
}

// frameLength returns the length of the WAV file at path in bulletin frames.
func (s *Service) frameLength(ctx context.Context, path string) (int64, error) {
	seconds, err := s.wavLength(ctx, path)
	if err != nil {
		return 0, fmt.Errorf("probe %s: %w", path, err)
	}
	return frames(seconds), nil
}

// pin hard-links path into dir, so the bulletin keeps reading this version of
// the file when an upload replaces it or a removal deletes it.
func pin(dir, path string) (string, error) {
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
// [mixed] stream: every block delayed to its start and the shaped bed,
// summed at their own levels and padded to the planned end.
func (t timeline) graph() (inputs, filters []string) {
	// Only a stereo bed needs the mono speech upmixed; a dry mix stays mono
	// until the output.
	upmix := ""
	if t.bed != nil {
		upmix = "aformat=channel_layouts=stereo,"
	}
	var mix strings.Builder
	for i, b := range t.blocks {
		inputs = append(inputs, "-i", b.path)
		filters = append(filters, fmt.Sprintf("[%d:a]%sadelay=%dS:all=1[block%d]", i, upmix, b.start, i))
		fmt.Fprintf(&mix, "[block%d]", i)
	}
	if b := t.bed; b != nil {
		inputs = append(inputs, "-i", b.path)
		source := fmt.Sprintf("[%d:a]", len(t.blocks))
		if b.loopLen > 0 {
			filters = append(filters,
				source+"asplit=2[bed_once][bed_rest]",
				fmt.Sprintf("[bed_once]atrim=end_sample=%d[bed_head]", b.loopFrom),
				fmt.Sprintf("[bed_rest]atrim=start_sample=%d,asetpts=PTS-STARTPTS,aloop=loop=-1:size=%d[bed_body]",
					b.loopFrom, b.loopLen),
				"[bed_head][bed_body]concat=n=2:v=0:a=1[bed_looped]")
			source = "[bed_looped]"
		}
		shaped := fmt.Sprintf("%satrim=end_sample=%d", source, b.end)
		if b.end > b.fadeFrom {
			shaped += fmt.Sprintf(",afade=t=out:ss=%d:ns=%d", b.fadeFrom, b.end-b.fadeFrom)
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

// stationVoiceFiles pins the jingle's bed, intro and outro that the bulletin
// plays in dir and returns their pinned paths, empty for each it plays
// without. Only a part the station-voice recorded when the stories were
// selected plays, so a later bulletin does not mix a file left behind by a
// removal. A jingle that is not recorded, or a recorded part whose file is
// not a readable regular file, logs a warning: the bulletin is still made.
func (s *Service) stationVoiceFiles(dir string, stationID int64, jingle repository.BulletinMix) (bed, intro, outro string) {
	if jingle.VoiceID == nil {
		logger.Warn("No voice for the jingle, generating bulletin without it", "station_id", stationID)
		return "", "", ""
	}
	voiceID := *jingle.VoiceID
	usable := func(part models.StationVoicePart, file string) string {
		if file == "" {
			if part == models.PartJingle {
				logger.Warn("Station-voice has no jingle, generating bulletin without it", "station_id", stationID, "voice_id", voiceID)
			}
			return ""
		}
		path := utils.StationVoicePath(s.config, stationID, voiceID, part)
		pinned, err := pin(dir, path)
		if err == nil {
			err = validateStationVoiceFile(pinned)
		}
		if err != nil {
			logger.Warn("Station-voice file is not usable, generating bulletin without it", "part", part, "path", path, "error", err)
			return ""
		}
		return pinned
	}

	return usable(models.PartJingle, jingle.JingleFile), usable(models.PartIntro, jingle.IntroFile), usable(models.PartOutro, jingle.OutroFile)
}

// bulletinArgs completes the mix graph with outFilter on [mixed] so both
// loudnorm passes process exactly the same input graph.
func bulletinArgs(inputs, filters []string, outFilter string) []string {
	graph := strings.Join(filters, ";") + ";[mixed]" + outFilter + "[out]"
	return slices.Concat(inputs, []string{"-filter_complex", graph, "-map", "[out]"})
}

// validateStationVoiceFile checks that path is a readable regular file.
func validateStationVoiceFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("path is not a regular file")
	}

	file, err := os.Open(path) //nolint:gosec // Path is built internally from the configured storage root and numeric IDs.
	if err != nil {
		return fmt.Errorf("open file: %w", err)
	}
	openedInfo, statErr := file.Stat()
	closeErr := file.Close()
	if statErr != nil {
		return fmt.Errorf("stat opened file: %w", statErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close file: %w", closeErr)
	}
	if !openedInfo.Mode().IsRegular() {
		return fmt.Errorf("opened path is not a regular file")
	}
	return nil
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
