package services

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// Several voices can record a story. The story audio is the recording of the
// story's own voice; the recordings of other voices are stored separately.

// ListRecordings returns every voice's recording of a story: the story audio
// first, then those of other voices by voice ID.
func (s *StoryService) ListRecordings(ctx context.Context, storyID int64) ([]models.Recording, error) {
	story, err := s.GetByID(ctx, storyID)
	if err != nil {
		return nil, err
	}
	others, err := s.storyRepo.Recordings(ctx, storyID)
	if err != nil {
		return nil, apperrors.TranslateRepoErrorWithID("Story", storyID, apperrors.OpQuery, err)
	}

	recordings := make([]models.Recording, 0, len(others)+1)
	if story.VoiceID != nil && story.AudioFile != "" {
		recordings = append(recordings, models.Recording{
			VoiceID: *story.VoiceID, VoiceName: story.VoiceName, IsStoryVoice: true,
			DurationSeconds: story.DurationSeconds, AudioURL: recordingURL(storyID, *story.VoiceID),
		})
	}
	for _, recording := range others {
		recordings = append(recordings, models.Recording{
			VoiceID: recording.VoiceID, VoiceName: recording.Voice.Name,
			DurationSeconds: &recording.DurationSeconds, AudioURL: recordingURL(storyID, recording.VoiceID),
		})
	}
	return recordings, nil
}

func recordingURL(storyID, voiceID int64) string {
	return fmt.Sprintf("/stories/%d/recordings/%d/audio", storyID, voiceID)
}

// CheckRecordingUpload checks, before the upload is read, that story storyID
// is writable and voice voiceID exists.
func (s *StoryService) CheckRecordingUpload(ctx context.Context, storyID, voiceID int64) error {
	if _, err := s.GetByIDForWrite(ctx, storyID); err != nil {
		return err
	}
	return requireExists(ctx, s.voiceRepo.Exists, "Voice", voiceID)
}

// ProcessRecording converts and publishes voiceID's recording of storyID. A
// take of the story's own voice, or the first take of a story, becomes the
// story audio in that voice, as an upload with voice_id does; any other take
// is that voice's own recording. Which one it is gets decided with the story
// locked, when the take is published.
func (s *StoryService) ProcessRecording(ctx context.Context, storyID, voiceID int64, tempPath string, actorUserID *int64) error {
	_, err := s.publishTake(ctx, storyID, tempPath, func(txCtx context.Context, duration float64) (string, int64, error) {
		file := utils.NewRecordingFilename(storyID, voiceID)
		err := s.storyRepo.SaveRecording(txCtx, storyID, voiceID, file, duration, actorUserID)
		if errors.Is(err, repository.ErrStoryVoiceRecording) {
			return s.placeStoryAudio(txCtx, storyID, repository.StoryAudioUpdate{
				ActorUserID: actorUserID, Action: models.AuditActionAudio, VoiceID: &voiceID,
			}, duration)
		}
		return filepath.Join(s.config.Audio.ProcessedPath, file), 0, err
	})
	// The AudioError message omits its cause, which has ffprobe's message.
	if rejected := rejectedUpload("audio", errors.Unwrap(err)); rejected != nil {
		return rejected
	}
	return err
}

// DeleteRecording removes voiceID's recording of storyID; the cleanup sweeps
// its file. The story audio cannot be removed here.
func (s *StoryService) DeleteRecording(ctx context.Context, storyID, voiceID int64, actorUserID *int64) error {
	if _, err := s.GetByIDForWrite(ctx, storyID); err != nil {
		return err
	}
	err := s.storyRepo.DeleteRecording(ctx, storyID, voiceID, actorUserID)
	switch {
	case errors.Is(err, repository.ErrStoryVoiceRecording):
		return apperrors.Conflict("story.voice_recording", "The recording of the story's own voice is the story audio",
			"Replace it by uploading a new recording for this voice")
	case errors.Is(err, repository.ErrNotFound):
		return apperrors.NotFoundWithID("Recording", voiceID)
	}
	return apperrors.TranslateRepoErrorWithID("Story", storyID, apperrors.OpDelete, err)
}

// RecordingFile returns the processed filename of voiceID's recording of
// storyID, also of a deleted story.
func (s *StoryService) RecordingFile(ctx context.Context, storyID, voiceID int64) (string, error) {
	file, err := s.storyRepo.RecordingFile(ctx, storyID, voiceID)
	if errors.Is(err, repository.ErrNotFound) {
		return "", apperrors.NotFoundWithID("Recording", voiceID)
	}
	return file, apperrors.TranslateRepoError("Story", apperrors.OpQuery, err)
}
