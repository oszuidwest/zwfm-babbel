package repository

import (
	"context"
	"errors"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/gorm/clause"
)

// ErrStoryVoiceRecording reports a recording that is the story audio: a take
// of the story's own voice, or the first take of a story without audio.
var ErrStoryVoiceRecording = errors.New("recording is the story audio")

// lockLive locks a story that is not deleted until the surrounding
// transaction ends, so recording writes and story audio writes run one after
// another.
func (r *StoryRepository) lockLive(ctx context.Context, id int64) (*storyAuditRow, error) {
	story, err := readStoryAuditRow(DBFromContext(ctx, r.db).WithContext(ctx).
		Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}), id)
	if err == nil && story.DeletedAt != nil {
		return nil, &StoryDeletedError{ID: id, DeletedAt: *story.DeletedAt}
	}
	return story, err
}

// isStoryVoice reports whether voiceID is the voice of the story audio.
func (story *storyAuditRow) isStoryVoice(voiceID int64) bool {
	return story.hasAudio() && story.VoiceID != nil && *story.VoiceID == voiceID
}

// SaveRecording stores audioFile as voiceID's recording of story id, with
// its audit event. A take of the story's own voice, of a voice for a story
// whose audio has no voice, or for a story without audio returns
// ErrStoryVoiceRecording: it is the story audio. Inside a caller's
// transaction the story stays locked until that transaction commits, so the
// caller can publish the file before commit.
func (r *StoryRepository) SaveRecording(ctx context.Context, id, voiceID int64, audioFile string, duration float64, actorUserID *int64) error {
	return r.inTx(ctx, func(ctx context.Context) error {
		story, err := r.lockLive(ctx, id)
		if err != nil {
			return err
		}
		if !story.hasAudio() || story.VoiceID == nil || *story.VoiceID == voiceID {
			return ErrStoryVoiceRecording
		}
		db := DBFromContext(ctx, r.db).WithContext(ctx)
		var before []models.StoryRecording
		if err := db.Where("story_id = ? AND voice_id = ?", id, voiceID).Find(&before).Error; err != nil {
			return ParseDBError(err)
		}
		recording := models.StoryRecording{StoryID: id, VoiceID: voiceID, AudioFile: audioFile, DurationSeconds: duration}
		if err := db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&recording).Error; err != nil {
			return ParseDBError(err)
		}
		return r.auditRecording(ctx, id, actorUserID, before, []models.StoryRecording{recording})
	})
}

// DeleteRecording removes voiceID's recording of story id with its audit
// event. It returns ErrStoryVoiceRecording for the story audio and
// ErrNotFound when there is no such recording.
func (r *StoryRepository) DeleteRecording(ctx context.Context, id, voiceID int64, actorUserID *int64) error {
	return r.inTx(ctx, func(ctx context.Context) error {
		story, err := r.lockLive(ctx, id)
		if err != nil {
			return err
		}
		if story.isStoryVoice(voiceID) {
			return ErrStoryVoiceRecording
		}
		db := DBFromContext(ctx, r.db).WithContext(ctx)
		var before []models.StoryRecording
		if err := db.Where("story_id = ? AND voice_id = ?", id, voiceID).Find(&before).Error; err != nil {
			return ParseDBError(err)
		}
		if len(before) == 0 {
			return ErrNotFound
		}
		if err := db.Delete(&before[0]).Error; err != nil {
			return ParseDBError(err)
		}
		return r.auditRecording(ctx, id, actorUserID, before, nil)
	})
}

// auditRecording records a change of a voice's recording as an audio event
// of the story. before and after hold the recording, or nothing.
func (r *StoryRepository) auditRecording(ctx context.Context, id int64, actorUserID *int64, before, after []models.StoryRecording) error {
	values := func(recordings []models.StoryRecording) map[string]any {
		if len(recordings) == 0 {
			return map[string]any{"recording": nil}
		}
		rec := recordings[0]
		return map[string]any{"recording": map[string]any{
			"voice_id": rec.VoiceID, "audio_file": rec.AudioFile, "duration_seconds": rec.DurationSeconds,
		}}
	}
	return RecordAudit(ctx, models.AuditEvent{
		UserID: actorUserID, EntityType: models.AuditEntityStory, EntityID: id, Action: models.AuditActionAudio,
	}, values(before), values(after))
}

// Recordings returns the recordings of story id by voices other than its
// own, with their voices, ordered by voice.
func (r *StoryRepository) Recordings(ctx context.Context, id int64) ([]models.StoryRecording, error) {
	var recordings []models.StoryRecording
	err := r.db.WithContext(ctx).Preload("Voice").Where("story_id = ?", id).Order("voice_id").Find(&recordings).Error
	return recordings, ParseDBError(err)
}

// RecordingFile returns the processed filename of voiceID's recording of
// story id: the story audio for its own voice. A deleted story keeps its
// recordings for trash previews. It returns ErrNotFound without one.
func (r *StoryRepository) RecordingFile(ctx context.Context, id, voiceID int64) (string, error) {
	var file *string
	err := r.db.WithContext(ctx).Table("stories").
		Select("COALESCE(sr.audio_file, IF(stories.voice_id = ?, NULLIF(stories.audio_file, ''), NULL))", voiceID).
		Joins("LEFT JOIN story_recordings sr ON sr.story_id = stories.id AND sr.voice_id = ?", voiceID).
		Where("stories.id = ?", id).Scan(&file).Error
	if err != nil {
		return "", ParseDBError(err)
	}
	if file == nil {
		return "", ErrNotFound
	}
	return *file, nil
}

// RecordingFiles returns the stored filenames of every story recording.
func (r *StoryRepository) RecordingFiles(ctx context.Context) ([]string, error) {
	var files []string
	err := r.db.WithContext(ctx).Model(&models.StoryRecording{}).Pluck("audio_file", &files).Error
	return files, ParseDBError(err)
}
