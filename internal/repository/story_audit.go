package repository

import (
	"context"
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
// and TTS writes. Both reads lock the story row, so a transaction with an older
// snapshot compares its current values too. A non-nil ifMatch lists the entity
// tags of which the story must have one for write to run; otherwise it returns
// ErrModified. A deleted story takes only a delete or restore; other writes
// return StoryDeletedError. It returns the revision a recorded write made.
func (r *StoryRepository) withAudit(ctx context.Context, id int64, action models.AuditAction, actorUserID *int64, ifMatch []string, write func(context.Context, *storyAuditRow) error) (revision int64, err error) {
	err = r.inTx(ctx, func(ctx context.Context) error {
		db := DBFromContext(ctx, r.db).WithContext(ctx)
		locking := clause.Locking{Strength: clause.LockingStrengthUpdate}
		before, err := readStoryAuditRow(db.Clauses(locking), id)
		if err != nil {
			return err
		}
		if before.DeletedAt != nil && action != models.AuditActionDelete && action != models.AuditActionRestore {
			return &StoryDeletedError{ID: id, DeletedAt: *before.DeletedAt}
		}
		if ifMatch != nil && !slices.Contains(ifMatch, models.StoryETag(before.Revision)) {
			return ErrModified
		}
		if err := write(ctx, before); err != nil {
			return err
		}
		after, err := readStoryAuditRow(db.Clauses(locking), id)
		if err != nil {
			return err
		}
		changes, err := auditChanges(before.values(), after.values())
		if err != nil {
			return err
		}
		if changes == nil {
			// New audio overwrites the voice's file, so a publish with the same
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
	Title      string
	Text       string
	VoiceID    *int64
	Status     *string
	StartDate  models.Date
	EndDate    models.Date
	Weekdays   models.Weekdays
	IsBreaking bool
	Metadata   *datatypes.JSONMap
	DeletedAt  *time.Time
	Revision   int64
	// Recordings maps the voices that recorded the story to durations.
	Recordings datatypes.JSON
}

func readStoryAuditRow(db *gorm.DB, id int64) (*storyAuditRow, error) {
	var story storyAuditRow
	// The subquery takes no locks, because gap locks could deadlock two new
	// recordings. It reads the snapshot, which has this transaction's own change.
	if err := db.Table("stories").
		Select("stories.*, (SELECT JSON_OBJECTAGG(r.voice_id, r.duration_seconds) FROM story_recordings r WHERE r.story_id = stories.id) AS recordings").
		Where("id = ?", id).Take(&story).Error; err != nil {
		return nil, ParseDBError(err)
	}
	return &story, nil
}

func (story *storyAuditRow) values() map[string]any {
	return map[string]any{
		"title":       story.Title,
		"text":        story.Text,
		"voice_id":    story.VoiceID,
		"recordings":  story.Recordings,
		"status":      story.Status,
		"start_date":  story.StartDate,
		"end_date":    story.EndDate,
		"weekdays":    story.Weekdays,
		"is_breaking": story.IsBreaking,
		"metadata":    story.Metadata,
		"deleted_at":  story.DeletedAt,
	}
}
