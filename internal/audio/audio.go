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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/notify"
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

// JingleContext keeps the jingle, mix point and the station-voice's spoken
// segments stable across story shuffling.
type JingleContext struct {
	VoiceID  *int64
	MixPoint float64
	// Intro and Outro are the durations of the station-voice's spoken intro
	// and outro in seconds; nil when it has none.
	Intro, Outro *float64
	// BedLoop repeats a jingle that is shorter than the bulletin.
	BedLoop bool
	// BedFadeOut is how long the jingle plays on after the spoken audio while
	// it fades out, in seconds.
	BedFadeOut float64
}

// BulletinSeconds returns the length of the bulletin that CreateBulletin mixes
// from stories and jingle, computed from their stored durations.
func BulletinSeconds(station *models.Station, stories []repository.BulletinStoryData, jingle JingleContext) float64 {
	var seconds float64
	parts := len(stories)
	for _, story := range stories {
		if story.DurationSeconds != nil {
			seconds += *story.DurationSeconds
		}
	}
	for _, segment := range []*float64{jingle.Intro, jingle.Outro} {
		if segment != nil {
			seconds += *segment
			parts++
		}
	}

	if station.PauseSeconds > 0 && parts > 1 {
		seconds += station.PauseSeconds * float64(parts-1)
	}
	if jingle.MixPoint > 0 {
		seconds += jingle.MixPoint
	}
	return seconds + jingle.BedFadeOut
}

// Service runs FFmpeg operations using configured storage paths and binaries.
type Service struct {
	config *config.Config
	alerts notify.Alerter
}

// NewService returns an audio service using cfg.
func NewService(cfg *config.Config, alerts notify.Alerter) *Service {
	return &Service{config: cfg, alerts: notify.OrDiscard(alerts)}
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
// It returns the duration in seconds.
//
// It returns [ErrUndecodable] when the input is not decodable audio, and a
// [SilentError] without writing outputPath when the input is silent or below
// -50 LUFS (-50 dBTP when integrated loudness is unavailable).
func (s *Service) ConvertStoryToWAV(ctx context.Context, inputPath, outputPath string) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, conversionTimeout)
	defer cancel()
	if err := s.probeAudio(ctx, inputPath); err != nil {
		return 0, err
	}
	stats, err := s.measureLoudness(ctx, inputPath)
	if err != nil {
		return 0, err
	}

	if stats.tooQuiet() {
		return 0, &SilentError{stats: stats}
	}

	if err := s.convertToWAV(ctx, inputPath, outputPath, Mono, storyNormalizationFilter(stats)); err != nil {
		return 0, err
	}
	return s.Duration(ctx, outputPath)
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
		"-ar", "48000",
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

func (s *Service) measureLoudness(ctx context.Context, inputPath string) (loudnormStats, error) {
	return s.measureLoudnessWithArgs(ctx,
		"-i", inputPath,
		"-af", monoDownmixFilter+","+loudnessMeasurementFilter,
	)
}

// measureLoudnessWithArgs measures loudness using caller-supplied FFmpeg arguments.
func (s *Service) measureLoudnessWithArgs(ctx context.Context, args ...string) (loudnormStats, error) {
	// #nosec G204 - FFmpegPath is from config and args are constructed internally
	cmd := exec.CommandContext(ctx, s.config.Audio.FFmpegPath, append(args, "-f", "null", "-")...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return loudnormStats{}, fmt.Errorf("ffmpeg failed to measure loudness: %w. output: %s", commandError(ctx, err), string(output))
	}

	stats, err := parseLoudnormStats(string(output))
	if err != nil {
		s.alerts.Alert(ctx, notify.Event{
			Key:     "audio:loudnorm-parse",
			Summary: "FFmpeg loudnorm output could not be parsed",
			Details: err.Error(),
		})
		return loudnormStats{}, err
	}
	s.alerts.Resolve(ctx, "audio:loudnorm-parse", "FFmpeg loudnorm parsing recovered", "Loudness measurements can be parsed again.")
	return stats, nil
}

// storyNormalizationFilter uses dynamic mode when integrated loudness is unavailable.
func storyNormalizationFilter(stats loudnormStats) string {
	filter := monoDownmixFilter + "," + loudnessNormalizationFilter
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

// CreateBulletin mixes stories with the selected jingle into outputPath.
// Two-pass normalization preserves the stereo mix's voice-to-bed balance.
func (s *Service) CreateBulletin(
	ctx context.Context,
	station *models.Station,
	stories []repository.BulletinStoryData,
	jingle JingleContext,
	outputPath string,
) error {
	if len(stories) == 0 {
		return fmt.Errorf("no stories to create bulletin")
	}

	inputs, filters := s.buildBulletinMix(ctx, station, stories, jingle)

	stats, err := s.measureLoudnessWithArgs(ctx, bulletinArgs(inputs, filters, loudnessMeasurementFilter)...)
	if err != nil {
		return err
	}

	args := append(bulletinArgs(inputs, filters, bulletinNormalizationFilter(stats)),
		"-ac", strconv.Itoa(int(Stereo)),
		"-ar", "48000",
		"-y", outputPath)

	return s.executeFFmpegCommand(ctx, args)
}

// buildBulletinMix constructs the FFmpeg inputs and filter graph that produce
// the unnormalized [mixed] stream: the intro, the stories in playback order
// and the outro with the configured pauses, concatenated and delayed to a
// positive mix point. A fade-out adds its length as silence after the spoken
// audio, so the bed can play on while it fades.
func (s *Service) buildBulletinMix(
	ctx context.Context,
	station *models.Station,
	stories []repository.BulletinStoryData,
	jingle JingleContext,
) ([]string, []string) {
	paths := make([]string, 0, len(stories)+2)
	if jingle.Intro != nil && jingle.VoiceID != nil {
		paths = append(paths, utils.SegmentPath(s.config, station.ID, *jingle.VoiceID, models.SegmentIntro))
	}
	for _, story := range stories {
		paths = append(paths, utils.StoryPath(s.config, story.ID))
	}
	if jingle.Outro != nil && jingle.VoiceID != nil {
		paths = append(paths, utils.SegmentPath(s.config, station.ID, *jingle.VoiceID, models.SegmentOutro))
	}

	var inputs, filters []string
	var concatInputs strings.Builder
	for i, path := range paths {
		inputs = append(inputs, "-i", path)

		if station.PauseSeconds > 0 && i < len(paths)-1 {
			padMs := int(station.PauseSeconds * 1000)
			filters = append(filters, fmt.Sprintf("[%d:a]apad=pad_dur=%dms[padded%d]", i, padMs, i))
		} else {
			filters = append(filters, fmt.Sprintf("[%d:a]anull[padded%d]", i, i))
		}
		fmt.Fprintf(&concatInputs, "[padded%d]", i)
	}
	filters = append(filters, fmt.Sprintf("%sconcat=n=%d:v=0:a=1[concat_messages]", concatInputs.String(), len(paths)))

	var timing []string
	if jingle.MixPoint > 0 {
		timing = append(timing, fmt.Sprintf("adelay=%d", int(jingle.MixPoint*1000)))
	}
	if jingle.BedFadeOut > 0 {
		timing = append(timing, fmt.Sprintf("apad=pad_dur=%dms", int(jingle.BedFadeOut*1000)))
	}
	if len(timing) == 0 {
		timing = append(timing, "anull")
	}
	filters = append(filters, "[concat_messages]"+strings.Join(timing, ",")+"[messages]")

	fadeStart := BulletinSeconds(station, stories, jingle) - jingle.BedFadeOut
	return s.addJingleMix(ctx, inputs, filters, station, jingle, len(paths), fadeStart)
}

// bulletinArgs completes the mix graph with outFilter on [mixed] so both
// loudnorm passes process exactly the same input graph.
func bulletinArgs(inputs, filters []string, outFilter string) []string {
	graph := strings.Join(filters, ";") + ";[mixed]" + outFilter + "[out]"
	return slices.Concat(inputs, []string{"-filter_complex", graph, "-map", "[out]"})
}

// addJingleMix adds the optional bed, reports availability, and labels the
// result for final loudness normalization. The bed is input inputCount; with
// a fade-out it fades from fadeStart seconds to the end of the bulletin.
func (s *Service) addJingleMix(
	ctx context.Context,
	args, filters []string,
	station *models.Station,
	jingle JingleContext,
	inputCount int,
	fadeStart float64,
) ([]string, []string) {
	alertKey := fmt.Sprintf("bulletin:missing-jingle:station:%d", station.ID)
	if jingle.VoiceID == nil {
		logger.Debug("No voice ID in jingle context, generating bulletin without bed")
		s.alerts.Alert(ctx, notify.Event{
			Key:     alertKey,
			Summary: fmt.Sprintf("Bulletin for station %d has no jingle voice", station.ID),
			Details: "The bulletin was generated without a jingle because its selected story has no voice.",
		})
		filters = append(filters, "[messages]anull[mixed]")
		return args, filters
	}

	jinglePath := utils.JinglePath(s.config, station.ID, *jingle.VoiceID)

	if err := validateJingleFile(jinglePath); err != nil {
		if os.IsNotExist(err) {
			logger.Debug("Jingle file not found, generating bulletin without bed", "path", jinglePath)
		} else {
			logger.Warn("Jingle file is not usable", "path", jinglePath, "error", err)
		}
		s.alerts.Alert(ctx, notify.Event{
			Key:     alertKey,
			Summary: fmt.Sprintf("Jingle missing for station %d", station.ID),
			Details: fmt.Sprintf("Voice %d has no readable jingle at %s: %v. The bulletin was generated without a bed.", *jingle.VoiceID, jinglePath, err),
		})
		filters = append(filters, "[messages]anull[mixed]")
	} else {
		s.alerts.Resolve(ctx, alertKey, fmt.Sprintf("Jingle available again for station %d", station.ID),
			fmt.Sprintf("The jingle for voice %d is readable again.", *jingle.VoiceID))
		if jingle.BedLoop {
			// The mix ends with the spoken audio, so the endless loop stops there.
			args = append(args, "-stream_loop", "-1")
		}
		args = append(args, "-i", jinglePath)
		bed := fmt.Sprintf("[%d:a]", inputCount)
		// Upmix only the stories to preserve the jingle's stereo image.
		filters = append(filters, "[messages]aformat=channel_layouts=stereo[messages_stereo]")
		if jingle.BedFadeOut > 0 {
			filters = append(filters, fmt.Sprintf("%safade=t=out:st=%.3f:d=%.3f[bed]", bed, fadeStart, jingle.BedFadeOut))
			bed = "[bed]"
		}
		filters = append(filters,
			fmt.Sprintf("[messages_stereo]%samix=inputs=2:duration=first:dropout_transition=0[mixed]", bed))
	}

	return args, filters
}

// AvailableSegments returns jingle without an intro or outro whose file is
// not a readable regular file, alerting for each, and without a fade-out when
// there is no readable jingle to fade. The bulletin then plays without that
// part, and its recorded duration matches the mix.
func (s *Service) AvailableSegments(ctx context.Context, station *models.Station, jingle JingleContext) JingleContext {
	if jingle.VoiceID == nil {
		jingle.Intro, jingle.Outro, jingle.BedFadeOut = nil, nil, 0
		return jingle
	}
	voiceID := *jingle.VoiceID
	for _, part := range []struct {
		segment models.Segment
		seconds **float64
	}{
		{models.SegmentIntro, &jingle.Intro},
		{models.SegmentOutro, &jingle.Outro},
	} {
		segment, seconds := part.segment, part.seconds
		if *seconds == nil {
			continue
		}
		alertKey := fmt.Sprintf("bulletin:missing-%s:station:%d", segment, station.ID)
		path := utils.SegmentPath(s.config, station.ID, voiceID, segment)
		if err := validateJingleFile(path); err != nil {
			logger.Warn("Station-voice segment is not usable, generating bulletin without it",
				"segment", segment, "path", path, "error", err)
			s.alerts.Alert(ctx, notify.Event{
				Key:     alertKey,
				Summary: fmt.Sprintf("%s missing for station %d", segmentTitle(segment), station.ID),
				Details: fmt.Sprintf("Voice %d has no readable %s at %s: %v. The bulletin was generated without it.", voiceID, segment, path, err),
			})
			*seconds = nil
			continue
		}
		s.alerts.Resolve(ctx, alertKey, fmt.Sprintf("%s available again for station %d", segmentTitle(segment), station.ID),
			fmt.Sprintf("The %s for voice %d is readable again.", segment, voiceID))
	}
	if jingle.BedFadeOut > 0 && validateJingleFile(utils.JinglePath(s.config, station.ID, voiceID)) != nil {
		jingle.BedFadeOut = 0
	}
	return jingle
}

// segmentTitle returns segment's name for the start of a sentence.
func segmentTitle(segment models.Segment) string {
	if segment == models.SegmentIntro {
		return "Intro"
	}
	return "Outro"
}

// validateJingleFile checks that path is a readable regular file.
func validateJingleFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("jingle path is not a regular file")
	}

	file, err := os.Open(path) //nolint:gosec // Path is built internally from the configured storage root and numeric IDs.
	if err != nil {
		return fmt.Errorf("open jingle file: %w", err)
	}
	openedInfo, statErr := file.Stat()
	closeErr := file.Close()
	if statErr != nil {
		return fmt.Errorf("stat opened jingle file: %w", statErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close jingle file: %w", closeErr)
	}
	if !openedInfo.Mode().IsRegular() {
		return fmt.Errorf("opened jingle path is not a regular file")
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
