package handlers

import (
	"fmt"
	"net/http"
	"path/filepath"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// storyVoiceParams reads the story ID and voice ID of a recording route.
func storyVoiceParams(c *gin.Context) (int64, int64, bool) {
	storyID, ok := utils.IDParam(c)
	if !ok {
		return 0, 0, false
	}
	voiceID, ok := utils.NamedIDParam(c, "voice_id")
	return storyID, voiceID, ok
}

// ListStoryRecordings returns every voice's recording of a story.
func (h *Handlers) ListStoryRecordings(c *gin.Context) {
	storyID, ok := utils.IDParam(c)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}

	recordings, err := h.storySvc.ListRecordings(c.Request.Context(), storyID)
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}
	utils.Success(c, gin.H{"data": recordings})
}

// UploadStoryRecording validates and converts a voice's recording of a story.
func (h *Handlers) UploadStoryRecording(c *gin.Context) {
	storyID, voiceID, ok := storyVoiceParams(c)
	if !ok {
		return
	}

	if err := h.storySvc.CheckRecordingUpload(c.Request.Context(), storyID, voiceID); err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	tempPath, cleanup, ok := utils.SaveAudioUpload(c, h.config.Audio.TempPath, "audio", fmt.Sprintf("story_%d_voice_%d", storyID, voiceID))
	if !ok {
		return
	}
	defer cleanup() //nolint:errcheck // removeTempFile logs a failure.

	revision, err := h.storySvc.ProcessRecording(c.Request.Context(), storyID, voiceID, tempPath, actorUserID(c))
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}
	storyAudioChanged(c, http.StatusCreated, revision, "Recording uploaded successfully")
}

// ServeStoryRecording streams a voice's recording of a story.
func (h *Handlers) ServeStoryRecording(c *gin.Context) {
	storyID, voiceID, ok := storyVoiceParams(c)
	if !ok {
		return
	}

	file, err := h.storySvc.RecordingFile(c.Request.Context(), storyID, voiceID)
	if err != nil {
		handleServiceError(c, err, "Audio file")
		return
	}
	serveStoredAudio(c, "story_recordings", storyID, filepath.Join(h.config.Audio.ProcessedPath, file),
		fmt.Sprintf("story_%d_voice_%d.wav", storyID, voiceID))
}

// DeleteStoryRecording removes a voice's recording of a story.
func (h *Handlers) DeleteStoryRecording(c *gin.Context) {
	storyID, voiceID, ok := storyVoiceParams(c)
	if !ok {
		return
	}

	revision, err := h.storySvc.DeleteRecording(c.Request.Context(), storyID, voiceID, actorUserID(c))
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}
	storyAudioChanged(c, http.StatusOK, revision, "Recording deleted successfully")
}
