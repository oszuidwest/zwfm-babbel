package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// AudioConfig maps an audio endpoint to the stored filename and storage
// directory of its WAV file.
type AudioConfig struct {
	// TableName names the audio source the repository allows: a table, or
	// station_voice_intros and station_voice_outros for those columns of
	// station_voices.
	TableName  string
	FilePrefix string
	// FromOutput selects the bulletin output directory; the default is the
	// processed-audio directory. These match the directories the audio
	// pipeline writes to.
	FromOutput bool
}

// ServeAudio streams a stored WAV file for the route ID. It ignores query
// keys: the frontend adds a cache-busting v=<timestamp> after replacing the
// audio, and no key could change which file is served.
// Missing database records and missing files are both reported as 404 so
// callers do not need to distinguish metadata from storage state.
func (h *Handlers) ServeAudio(c *gin.Context, config AudioConfig) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	filePath, err := h.audioRepo.GetFilePath(c.Request.Context(), config.TableName, id)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			utils.ProblemNotFound(c, "Audio file")
			return
		}
		handleServiceError(c, apperrors.Database(config.TableName, apperrors.OpQuery.String(), err), "Audio file")
		return
	}

	baseDir := h.config.Audio.ProcessedPath
	if config.FromOutput {
		baseDir = h.config.Audio.OutputPath
	}
	audioPath := filepath.Join(baseDir, filePath)

	file, err := os.Open(audioPath) //nolint:gosec // Configured storage root and stored filename.
	if err != nil {
		audioFileError(c, config.TableName, id, audioPath, err)
		return
	}
	defer func() { _ = file.Close() }() // Read-only; closing cannot change the response.
	fileInfo, err := file.Stat()
	if err == nil && !fileInfo.Mode().IsRegular() {
		err = errors.New("not a regular audio file")
	}
	if err != nil {
		audioFileError(c, config.TableName, id, audioPath, err)
		return
	}
	if !validateAudioRange(c, fileInfo.Size()) {
		return
	}
	c.Header("Content-Type", "audio/wav")
	c.Header("Content-Disposition",
		fmt.Sprintf("inline; filename=\"%s_%d.wav\"", config.FilePrefix, id))

	reader := &audioReadTracker{source: file, size: fileInfo.Size()}
	http.ServeContent(c.Writer, c.Request, fileInfo.Name(), fileInfo.ModTime(), reader)
	if err := reader.failure(); err != nil {
		logger.Error("Failed to read audio file", "resource", config.TableName, "id", id, "path", audioPath, "error", err)
	}
}

// audioFileError reports storage failures before any audio headers are written.
func audioFileError(c *gin.Context, resource string, id int64, path string, err error) {
	if os.IsNotExist(err) {
		logger.Warn("Audio file missing for existing record", "resource", resource, "id", id, "path", path)
		utils.ProblemNotFound(c, "Audio file")
	} else {
		logger.Error("Failed to access audio file", "resource", resource, "id", id, "path", path, "error", err)
		utils.ProblemInternalServer(c, "Failed to access audio file")
	}
}

func validateAudioRange(c *gin.Context, size int64) bool {
	if validByteRange(c.GetHeader("Range"), size) {
		return true
	}
	c.Header("Content-Range", fmt.Sprintf("bytes */%d", size))
	utils.ProblemCustom(
		c,
		utils.ProblemTypeRangeNotSatisfiable,
		"Range Not Satisfiable",
		http.StatusRequestedRangeNotSatisfiable,
		"The requested byte range is invalid or does not overlap the audio file",
	)
	return false
}

// validByteRange mirrors net/http's byte-range validation (parseRange in
// net/http/fs.go) so invalid ranges can use the API's Problem Details
// response before file serving begins.
func validByteRange(header string, size int64) bool {
	if header == "" {
		return true
	}
	const prefix = "bytes="
	if !strings.HasPrefix(header, prefix) {
		return false
	}

	sawOverlap := false
	noOverlap := false
	for value := range strings.SplitSeq(header[len(prefix):], ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		overlaps, ok := validRangeSpec(value, size)
		if !ok {
			return false
		}
		if overlaps {
			sawOverlap = true
		} else {
			noOverlap = true
		}
	}

	if noOverlap && !sawOverlap {
		// net/http forgives non-overlapping ranges on empty files.
		return size == 0
	}
	return true
}

// validRangeSpec validates a single byte-range spec ("start-end" or "-suffix")
// and reports whether it overlaps a file of the given size. A start past the
// end of the file is not an error on its own, only when no spec overlaps.
func validRangeSpec(value string, size int64) (overlaps, ok bool) {
	start, end, found := strings.Cut(value, "-")
	if !found {
		return false, false
	}
	start = strings.TrimSpace(start)
	end = strings.TrimSpace(end)
	if start == "" {
		if end == "" || strings.HasPrefix(end, "-") {
			return false, false
		}
		suffix, err := strconv.ParseInt(end, 10, 64)
		if err != nil || suffix <= 0 {
			return false, false
		}
		return true, true
	}

	first, err := strconv.ParseInt(start, 10, 64)
	if err != nil || first < 0 {
		return false, false
	}
	if first >= size {
		return false, true
	}
	if end != "" {
		last, err := strconv.ParseInt(end, 10, 64)
		if err != nil || first > last {
			return false, false
		}
	}
	return true, true
}

// UploadStoryAudio validates and converts an uploaded story file.
// The story must exist and have a voice before temporary upload data is accepted.
func (h *Handlers) UploadStoryAudio(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	if err := h.storySvc.CheckAudioUpload(c.Request.Context(), id); err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	tempPath, cleanup, ok := utils.SaveAudioUpload(c, h.config.Audio.TempPath, "audio", fmt.Sprintf("story_%d", id))
	if !ok {
		return
	}
	defer deferCleanup(cleanup, "audio file")()

	if err := h.storySvc.ProcessAudio(c.Request.Context(), id, tempPath, actorUserID(c)); err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	utils.CreatedWithMessage(c, "Audio uploaded successfully")
}

// UploadStationVoiceAudio validates and converts a station-voice jingle.
// The current relationship supplies the station and voice IDs used for the
// canonical output filename.
func (h *Handlers) UploadStationVoiceAudio(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	stationVoice, err := h.stationVoiceSvc.GetByID(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, "Station-voice relationship")
		return
	}

	tempPath, cleanup, ok := utils.SaveAudioUpload(c, h.config.Audio.TempPath, "jingle", fmt.Sprintf("station_%d_voice_%d", stationVoice.StationID, stationVoice.VoiceID))
	if !ok {
		return
	}
	defer deferCleanup(cleanup, "jingle file")()

	if err := h.stationVoiceSvc.ProcessJingle(c.Request.Context(), stationVoice, tempPath); err != nil {
		handleServiceError(c, err, "Jingle processing")
		return
	}

	utils.CreatedWithMessage(c, "Jingle uploaded successfully")
}

// UploadStationVoiceSegment validates and converts a station-voice intro or
// outro, sent in the form field named after segment.
func (h *Handlers) UploadStationVoiceSegment(c *gin.Context, segment models.Segment) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	stationVoice, err := h.stationVoiceSvc.GetByID(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, "Station-voice relationship")
		return
	}

	tempPath, cleanup, ok := utils.SaveAudioUpload(c, h.config.Audio.TempPath, string(segment),
		fmt.Sprintf("station_%d_voice_%d_%s", stationVoice.StationID, stationVoice.VoiceID, segment))
	if !ok {
		return
	}
	defer deferCleanup(cleanup, string(segment)+" file")()

	if err := h.stationVoiceSvc.ProcessSegment(c.Request.Context(), stationVoice, segment, tempPath); err != nil {
		handleServiceError(c, err, "Station-voice "+string(segment))
		return
	}

	if segment == models.SegmentIntro {
		utils.CreatedWithMessage(c, "Intro uploaded successfully")
	} else {
		utils.CreatedWithMessage(c, "Outro uploaded successfully")
	}
}
