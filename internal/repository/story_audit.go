package repository

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// withAudit runs write in a transaction with the story row locked and records
// the before/after difference as one story audit event, which raises the
// story's revision. Writes that change nothing are not recorded, except audio
// and TTS writes. Both reads are locking reads, so a transaction with an older
// snapshot compares current values too. A non-nil ifMatch lists the entity
// tags of which the story must have one for write to run; otherwise it
// returns ErrModified. It returns the revision a recorded write made.
func (r *StoryRepository) withAudit(ctx context.Context, id int64, action models.AuditAction, actorUserID *int64, ifMatch []string, write func(context.Context, *storyAuditRow) error) (int64, error) {
	return r.withAuditValues(ctx, id, action, actorUserID, ifMatch, func(ctx context.Context, before *storyAuditRow) (_, _ map[string]any, err error) {
		return nil, nil, write(ctx, before)
	})
}

// withAuditValues is withAudit for a write that also changes what the story
// row does not hold: write returns those values before and after it, which
// the audit event records next to the row's.
func (r *StoryRepository) withAuditValues(ctx context.Context, id int64, action models.AuditAction, actorUserID *int64, ifMatch []string, write func(context.Context, *storyAuditRow) (map[string]any, map[string]any, error)) (revision int64, err error) {
	err = r.inTx(ctx, func(ctx context.Context) error {
		db := DBFromContext(ctx, r.db).WithContext(ctx)
		locking := clause.Locking{Strength: clause.LockingStrengthUpdate}
		before, err := readStoryAuditRow(db.Clauses(locking), id)
		if err != nil {
			return err
		}
		if ifMatch != nil && !slices.Contains(ifMatch, models.StoryETag(before.Revision)) {
			return ErrModified
		}
		extraBefore, extraAfter, err := write(ctx, before)
		if err != nil {
			return err
		}
		after, err := readStoryAuditRow(db.Clauses(locking), id)
		if err != nil {
			return err
		}
		beforeValues, afterValues := before.values(), after.values()
		maps.Copy(beforeValues, extraBefore)
		maps.Copy(afterValues, extraAfter)
		changes, err := auditChanges(beforeValues, afterValues)
		if err != nil {
			return err
		}
		if changes == nil {
			// New audio overwrites story_{id}.wav, so a publish with the same
			// duration changes no column but still replaces what listeners hear.
			if action != models.AuditActionAudio && action != models.AuditActionTTS {
				return nil
			}
			changes = datatypes.JSON("{}")
		}
		if err := db.Table("stories").Where("id = ?", id).Update("revision", gorm.Expr("revision + 1")).Error; err != nil {
			return ParseDBError(err)
		}
		revision = before.Revision + 1
		return insertAuditEvents(ctx, []models.AuditEvent{{
			UserID: actorUserID, EntityType: models.AuditEntityStory, EntityID: id, Action: action, Changes: changes,
		}})
	})
	return revision, err
}

func (r *StoryRepository) inTx(ctx context.Context, fn func(context.Context) error) error {
	return NewTxManager(DBFromContext(ctx, r.db)).WithTransaction(ctx, fn)
}

// storyAuditRow keeps stored values, including NULLs and the deletion time.
// GORM reads it without applying Story.AfterFind or filtering deleted rows.
type storyAuditRow struct {
	Title           string
	Text            string
	VoiceID         *int64
	AudioFile       *string
	DurationSeconds *float64
	Status          *string
	StartDate       models.Date
	EndDate         models.Date
	Weekdays        models.Weekdays
	IsBreaking      bool
	Metadata        *datatypes.JSONMap
	DeletedAt       *time.Time
	Revision        int64
}

func readStoryAuditRow(db *gorm.DB, id int64) (*storyAuditRow, error) {
	var story storyAuditRow
	if err := db.Table("stories").Where("id = ?", id).Take(&story).Error; err != nil {
		return nil, ParseDBError(err)
	}
	return &story, nil
}

// hasAudio reports whether a live story has audio.
func (story *storyAuditRow) hasAudio() bool {
	return story.DeletedAt == nil && story.AudioFile != nil && *story.AudioFile != ""
}

func (story *storyAuditRow) values() map[string]any {
	return map[string]any{
		"title":            story.Title,
		"text":             story.Text,
		"voice_id":         story.VoiceID,
		"audio_file":       story.AudioFile,
		"duration_seconds": story.DurationSeconds,
		"status":           story.Status,
		"start_date":       story.StartDate,
		"end_date":         story.EndDate,
		"weekdays":         story.Weekdays,
		"is_breaking":      story.IsBreaking,
		"metadata":         story.Metadata,
		"deleted_at":       story.DeletedAt,
	}
}
