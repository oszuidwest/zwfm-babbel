package handlers

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// AudioConfig maps an audio endpoint to the stored filename and storage
// directory of its WAV file.
type AudioConfig struct {
	// TableName names the audio source the repository allows: stories or
	// bulletins.
	TableName  string
	FilePrefix string
	// FromOutput selects the bulletin output directory; the default is the
	// processed-audio directory. These match the directories the audio
	// pipeline writes to.
	FromOutput bool
	// VoiceID is the voice of a story's recording.
	VoiceID int64
}

// ServeAudio streams a stored WAV file for the route ID. It ignores unknown
// query keys: the frontend adds a cache-busting v=<timestamp> after replacing
// the audio.
// Missing database records and missing files are both reported as 404 so
// callers do not need to distinguish metadata from storage state.
func (h *Handlers) ServeAudio(c *gin.Context, config AudioConfig) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	filePath, err := h.audioRepo.GetFilePath(c.Request.Context(), config.TableName, id, config.VoiceID)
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
	serveStoredAudio(c, config.TableName, id, filepath.Join(baseDir, filePath), fmt.Sprintf("%s_%d.wav", config.FilePrefix, id))
}

// serveStoredAudio streams the WAV file at audioPath, with Range support, as
// downloadName. resource and id identify it in logs.
func serveStoredAudio(c *gin.Context, resource string, id int64, audioPath, downloadName string) {
	file, err := os.Open(audioPath) //nolint:gosec // Configured storage root and stored filename.
	if err != nil {
		audioFileError(c, resource, id, audioPath, err)
		return
	}
	defer func() { _ = file.Close() }() // Read-only; closing cannot change the response.
	fileInfo, err := file.Stat()
	if err == nil && !fileInfo.Mode().IsRegular() {
		err = errors.New("not a regular audio file")
	}
	if err != nil {
		audioFileError(c, resource, id, audioPath, err)
		return
	}
	w := newRangeProblemWriter(c, fileInfo.Size())
	c.Header("Content-Type", "audio/wav")
	c.Header("Content-Disposition", fmt.Sprintf("inline; filename=\"%s\"", downloadName))

	reader := &audioReadTracker{source: file, size: fileInfo.Size()}
	http.ServeContent(w, c.Request, fileInfo.Name(), fileInfo.ModTime(), reader)
	if err := reader.failure(); err != nil {
		logger.Error("Failed to read audio file", "resource", resource, "id", id, "path", audioPath, "error", err)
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

// rangeProblemWriter lets ServeContent decide the status and turns its
// plain-text 416 into Problem Details with the headers set before serving.
type rangeProblemWriter struct {
	gin.ResponseWriter
	c       *gin.Context
	size    int64
	headers http.Header
}

func newRangeProblemWriter(c *gin.Context, size int64) *rangeProblemWriter {
	return &rangeProblemWriter{ResponseWriter: c.Writer, c: c, size: size, headers: c.Writer.Header().Clone()}
}

func (w *rangeProblemWriter) WriteHeader(code int) {
	if code != http.StatusRequestedRangeNotSatisfiable {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	clear(w.Header())
	maps.Copy(w.Header(), w.headers)
	w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", w.size))
	utils.ProblemCustom(w.c, utils.ProblemTypeRangeNotSatisfiable, "Range Not Satisfiable",
		http.StatusRequestedRangeNotSatisfiable, "The requested byte range is invalid or does not overlap the audio file")
}

func (w *rangeProblemWriter) Write(p []byte) (int, error) {
	if w.Status() == http.StatusRequestedRangeNotSatisfiable {
		return len(p), nil // ServeContent's plain-text error body.
	}
	return w.ResponseWriter.Write(p)
}

// recordingVoiceID reads the required voice_id query parameter that names a
// recording of a story.
func recordingVoiceID(c *gin.Context) (int64, bool) {
	voiceID, ok := optionalVoiceID(c)
	if !ok {
		return 0, false
	}
	if voiceID == nil {
		utils.ProblemQueryValidation(c, "Invalid query parameter",
			apperrors.FieldError{Field: "voice_id", Code: apperrors.CodeRequired, Message: "is required"})
		return 0, false
	}
	return *voiceID, true
}

// GetStoryAudio serves the recording of a story by the voice in voice_id.
func (h *Handlers) GetStoryAudio(c *gin.Context) {
	voiceID, ok := recordingVoiceID(c)
	if !ok {
		return
	}
	h.ServeAudio(c, AudioConfig{TableName: "stories", FilePrefix: "story", VoiceID: voiceID})
}

// DeleteStoryAudio removes the recording of a story by the voice in voice_id.
func (h *Handlers) DeleteStoryAudio(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}
	voiceID, ok := recordingVoiceID(c)
	if !ok {
		return
	}
	if err := h.storySvc.DeleteRecording(c.Request.Context(), id, voiceID, actorUserID(c)); err != nil {
		handleServiceError(c, err, "Recording")
		return
	}
	utils.NoContent(c)
}

// UploadStoryAudio validates and converts an uploaded story file.
// The story must exist and have or be given a voice before temporary upload
// data is accepted.
func (h *Handlers) UploadStoryAudio(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	voiceID, ok := optionalVoiceID(c)
	if !ok {
		return
	}
	voice, err := h.storySvc.CheckAudioUpload(c.Request.Context(), id, voiceID)
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	tempPath, cleanup, ok := utils.SaveAudioUpload(c, h.config.Audio.TempPath, "audio", fmt.Sprintf("story_%d", id))
	if !ok {
		return
	}
	defer cleanup() //nolint:errcheck // removeTempFile logs a failure.

	revision, err := h.storySvc.ProcessAudio(c.Request.Context(), id, tempPath, voice, actorUserID(c))
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	storyAudioCreated(c, revision, "Audio uploaded successfully")
}
