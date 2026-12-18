package repository

import (
	"context"
	"errors"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/gorm/clause"
)

var (
	// ErrStoryVoiceRecording reports a recording that is the story audio: a
	// take of the story's own voice, or the first take of a story without
	// audio.
	ErrStoryVoiceRecording = errors.New("recording is the story audio")

	// ErrNoRecording reports a voice without a recording of the story.
	ErrNoRecording = errors.New("voice has no recording of the story")
)

// storyTakes is every voice's recording of every story, deleted stories
// included: the story audio in the story's own voice, and the recordings of
// other voices. A voice has at most one, because story audio in a voice
// removes that voice's recording.
const storyTakes = `(SELECT id AS story_id, voice_id, audio_file, duration_seconds, TRUE AS is_story_voice
	FROM stories WHERE voice_id IS NOT NULL AND audio_file != ''
	UNION ALL
	SELECT story_id, voice_id, audio_file, duration_seconds, FALSE FROM story_recordings) AS takes`

// SaveRecording stores audioFile as voiceID's recording of story id, with
// its audit event. A take of the story's own voice, of a voice for a story
// whose audio has no voice, or for a story without audio returns
// ErrStoryVoiceRecording: it is the story audio. Inside a caller's
// transaction the story stays locked until that transaction commits, so the
// caller can publish the file before commit.
func (r *StoryRepository) SaveRecording(ctx context.Context, id, voiceID int64, audioFile string, duration float64, actorUserID *int64) error {
	return r.changeRecording(ctx, id, voiceID, actorUserID, func(story *storyAuditRow, _ *models.StoryRecording) (*models.StoryRecording, error) {
		if !story.hasAudio() || story.VoiceID == nil || *story.VoiceID == voiceID {
			return nil, ErrStoryVoiceRecording
		}
		return &models.StoryRecording{StoryID: id, VoiceID: voiceID, AudioFile: audioFile, DurationSeconds: duration}, nil
	})
}

// DeleteRecording removes voiceID's recording of story id with its audit
// event. It returns ErrStoryVoiceRecording for the story audio and
// ErrNoRecording when there is no such recording.
func (r *StoryRepository) DeleteRecording(ctx context.Context, id, voiceID int64, actorUserID *int64) error {
	return r.changeRecording(ctx, id, voiceID, actorUserID, func(story *storyAuditRow, before *models.StoryRecording) (*models.StoryRecording, error) {
		switch {
		case story.hasAudio() && story.VoiceID != nil && *story.VoiceID == voiceID:
			return nil, ErrStoryVoiceRecording
		case before == nil:
			return nil, ErrNoRecording
		}
		return nil, nil
	})
}

// changeRecording replaces voiceID's recording of a live story id, nil when
// there is none, with what change returns, nil to delete it, and records the
// change as an audio event of the story. The story stays locked until the
// surrounding transaction ends, so recording and story audio writes run one
// after another.
func (r *StoryRepository) changeRecording(ctx context.Context, id, voiceID int64, actorUserID *int64,
	change func(story *storyAuditRow, before *models.StoryRecording) (*models.StoryRecording, error),
) error {
	return r.inTx(ctx, func(ctx context.Context) error {
		db := DBFromContext(ctx, r.db).WithContext(ctx)
		story, err := readStoryAuditRow(db.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}), id)
		if err != nil {
			return err
		}
		if story.DeletedAt != nil {
			return &StoryDeletedError{ID: id, DeletedAt: *story.DeletedAt}
		}
		var found []models.StoryRecording
		if err := db.Where("story_id = ? AND voice_id = ?", id, voiceID).Find(&found).Error; err != nil {
			return ParseDBError(err)
		}
		var before *models.StoryRecording
		if len(found) > 0 {
			before = &found[0]
		}
		after, err := change(story, before)
		switch {
		case err != nil:
			return err
		case after != nil:
			err = db.Clauses(clause.OnConflict{UpdateAll: true}).Create(after).Error
		case before != nil:
			err = db.Delete(before).Error
		}
		if err != nil {
			return ParseDBError(err)
		}
		return RecordAudit(ctx, models.AuditEvent{
			UserID: actorUserID, EntityType: models.AuditEntityStory, EntityID: id, Action: models.AuditActionAudio,
		}, recordingAuditValues(before), recordingAuditValues(after))
	})
}

// recordingAuditValues describes a recording, or its absence, in a story's
// history.
func recordingAuditValues(recording *models.StoryRecording) map[string]any {
	if recording == nil {
		return map[string]any{"recording": nil}
	}
	return map[string]any{"recording": map[string]any{
		"voice_id": recording.VoiceID, "audio_file": recording.AudioFile, "duration_seconds": recording.DurationSeconds,
	}}
}

// Recordings returns every voice's recording of story id with voice names:
// the story audio first, then the others by voice. It sets no AudioURL.
func (r *StoryRepository) Recordings(ctx context.Context, id int64) ([]models.Recording, error) {
	recordings := []models.Recording{}
	err := r.db.WithContext(ctx).Table(storyTakes).
		Select("takes.voice_id, voices.name AS voice_name, takes.is_story_voice, takes.duration_seconds").
		Joins("JOIN voices ON voices.id = takes.voice_id").
		Where("takes.story_id = ?", id).Order("takes.is_story_voice DESC, takes.voice_id").Scan(&recordings).Error
	return recordings, ParseDBError(err)
}

// RecordingFile returns the processed filename of voiceID's recording of
// story id, also of a deleted story, or ErrNoRecording.
func (r *StoryRepository) RecordingFile(ctx context.Context, id, voiceID int64) (string, error) {
	var files []string
	err := r.db.WithContext(ctx).Table(storyTakes).
		Where("takes.story_id = ? AND takes.voice_id = ?", id, voiceID).Pluck("takes.audio_file", &files).Error
	if err != nil {
		return "", ParseDBError(err)
	}
	if len(files) == 0 {
		return "", ErrNoRecording
	}
	return files[0], nil
}

// RecordingFiles returns the stored filenames of every story recording.
func (r *StoryRepository) RecordingFiles(ctx context.Context) ([]string, error) {
	var files []string
	err := r.db.WithContext(ctx).Model(&models.StoryRecording{}).Pluck("audio_file", &files).Error
	return files, ParseDBError(err)
}
