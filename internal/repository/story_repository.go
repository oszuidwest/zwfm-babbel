package repository

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// StoryUpdate contains optional fields for updating a story.
// Nil pointer fields are not updated.
type StoryUpdate struct {
	ActorUserID *int64 `gorm:"-"`
	// IfMatch, if not nil, lists the entity tags of which the story must have one.
	IfMatch []string `gorm:"-"`

	Title      *string            `gorm:"column:title"`
	Text       *string            `gorm:"column:text"`
	VoiceID    *int64             `gorm:"column:voice_id"`
	Status     *string            `gorm:"column:status"`
	StartDate  *models.Date       `gorm:"column:start_date"`
	EndDate    *models.Date       `gorm:"column:end_date"`
	Weekdays   *models.Weekdays   `gorm:"column:weekdays"`
	Metadata   *datatypes.JSONMap `gorm:"column:metadata"`
	IsBreaking *bool              `gorm:"column:is_breaking"`
}

// StoryCreateData contains the data for creating a story.
type StoryCreateData struct {
	ActorUserID *int64

	Title      string
	Text       string
	VoiceID    *int64
	Status     string
	StartDate  time.Time
	EndDate    time.Time
	Weekdays   models.Weekdays
	IsBreaking bool
	Metadata   *datatypes.JSONMap

	ExternalID  *string
	ExternalURL *string
}

// StoryRepository provides story data access using GORM.
type StoryRepository struct {
	*GormRepository[models.Story]
}

// NewStoryRepository returns a story repository backed by db.
func NewStoryRepository(db *gorm.DB) *StoryRepository {
	return &StoryRepository{
		GormRepository: NewGormRepository[models.Story](db),
	}
}

// Create inserts a story and records its audit event.
func (r *StoryRepository) Create(ctx context.Context, data *StoryCreateData) (*models.Story, error) {
	story := &models.Story{
		Title:      data.Title,
		Text:       data.Text,
		VoiceID:    data.VoiceID,
		Status:     models.StoryStatus(data.Status),
		StartDate:  models.Date(data.StartDate),
		EndDate:    models.Date(data.EndDate),
		Weekdays:   data.Weekdays,
		IsBreaking: data.IsBreaking,
		Metadata:   data.Metadata,

		ExternalID:  data.ExternalID,
		ExternalURL: data.ExternalURL,
	}

	err := r.inTx(ctx, func(ctx context.Context) error {
		db := DBFromContext(ctx, r.db).WithContext(ctx)
		if err := db.Create(story).Error; err != nil {
			return ParseDBError(err)
		}
		row, err := readStoryAuditRow(db, story.ID)
		if err != nil {
			return err
		}
		return RecordAudit(ctx, models.AuditEvent{
			UserID: data.ActorUserID, EntityType: models.AuditEntityStory, EntityID: story.ID, Action: models.AuditActionCreate,
		}, nil, row.values())
	})
	if err != nil {
		return nil, err
	}
	return story, nil
}

// GetByID loads a story with its associated voice and its recordings.
func (r *StoryRepository) GetByID(ctx context.Context, id int64) (*models.Story, error) {
	var story models.Story
	db := DBFromContext(ctx, r.db).WithContext(ctx)
	if err := preloadRecordings(db).Joins("Voice").First(&story, id).Error; err != nil {
		return nil, ParseDBError(err)
	}
	return &story, nil
}

// preloadRecordings loads the recordings of stories by voice ID, with the
// names of their voices.
func preloadRecordings(db *gorm.DB) *gorm.DB {
	return db.Preload("Recordings", func(db *gorm.DB) *gorm.DB {
		return db.Joins("Voice").Order("story_recordings.voice_id")
	})
}

// GetByIDForWrite loads a story with its voice before a write, distinguishing deleted rows.
func (r *StoryRepository) GetByIDForWrite(ctx context.Context, id int64) (*models.Story, error) {
	story, err := r.GetByID(ctx, id)
	return story, r.classifyWriteError(ctx, id, err, false)
}

// UpdateByID reports writes to deleted stories as StoryDeletedError.
func (r *StoryRepository) UpdateByID(ctx context.Context, id int64, updates any) error {
	return r.classifyWriteError(ctx, id, r.GormRepository.UpdateByID(ctx, id, updates), true)
}

// classifyWriteError checks deletion only after a scoped operation misses. After
// a missed write, whose row lock withAudit already holds, the lookup locks so it
// sees a delete committed after the transaction's snapshot.
func (r *StoryRepository) classifyWriteError(ctx context.Context, id int64, err error, write bool) error {
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	var story models.Story
	db := DBFromContext(ctx, r.db).WithContext(ctx)
	if write {
		db = db.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate})
	}
	if lookupErr := db.Unscoped().Select("deleted_at").First(&story, id).Error; lookupErr != nil {
		return ParseDBError(lookupErr)
	}
	if story.DeletedAt.Valid {
		return &StoryDeletedError{ID: id, DeletedAt: story.DeletedAt.Time}
	}
	return err
}

// Update applies non-nil story fields. A date that puts the end before the
// start, with the other date as stored under the row lock, returns
// ErrStoryDateOrder.
func (r *StoryRepository) Update(ctx context.Context, id int64, u *StoryUpdate) error {
	updateMap := BuildUpdateMap(u)
	if len(updateMap) == 0 {
		return nil
	}
	_, err := r.withAudit(ctx, id, models.AuditActionUpdate, u.ActorUserID, u.IfMatch, func(ctx context.Context, before *storyAuditRow) error {
		// Compare calendar days, as stored, whatever the time and zone of a date.
		day := func(d *models.Date) string { return time.Time(*d).Format(time.DateOnly) }
		start, end := day(cmp.Or(u.StartDate, &before.StartDate)), day(cmp.Or(u.EndDate, &before.EndDate))
		// A deleted story fails below with its deletion time.
		if (u.StartDate != nil || u.EndDate != nil) && before.DeletedAt == nil && end < start {
			return ErrStoryDateOrder
		}
		return r.UpdateByID(ctx, id, updateMap)
	})
	return err
}

// UpdateAndRead applies Update and reads the story in the same transaction,
// so the story it returns has the revision of this write, not of a later one.
func (r *StoryRepository) UpdateAndRead(ctx context.Context, id int64, u *StoryUpdate) (*models.Story, error) {
	var story *models.Story
	err := r.inTx(ctx, func(ctx context.Context) error {
		if err := r.Update(ctx, id, u); err != nil {
			return err
		}
		var err error
		story, err = r.GetByID(ctx, id)
		return err
	})
	return story, err
}

// SoftDelete marks a story as deleted without removing it from the database.
func (r *StoryRepository) SoftDelete(ctx context.Context, id int64, actorUserID *int64, ifMatch []string) error {
	_, err := r.withAudit(ctx, id, models.AuditActionDelete, actorUserID, ifMatch, func(ctx context.Context, before *storyAuditRow) error {
		if before.DeletedAt != nil {
			return nil
		}
		return r.Delete(ctx, id)
	})
	return err
}

// Restore clears the deleted_at timestamp. With deleteEventID, a deleted story
// is restored only when that delete audit event is its current deletion.
func (r *StoryRepository) Restore(ctx context.Context, id int64, actorUserID, deleteEventID *int64, ifMatch []string) error {
	_, err := r.withAudit(ctx, id, models.AuditActionRestore, actorUserID, ifMatch, func(ctx context.Context, before *storyAuditRow) error {
		db := DBFromContext(ctx, r.db)
		if deleteEventID != nil && before.DeletedAt != nil {
			if err := r.checkCurrentDeletion(ctx, id, *deleteEventID); err != nil {
				return err
			}
		}
		result := db.WithContext(ctx).Unscoped().Model(&models.Story{}).
			Where("id = ?", id).
			Update("deleted_at", nil)
		if result.Error != nil {
			return ParseDBError(result.Error)
		}
		if result.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
	return err
}

// checkCurrentDeletion checks the latest delete event for a deleted, locked story.
// Its locking read sees an event committed after the transaction snapshot.
func (r *StoryRepository) checkCurrentDeletion(ctx context.Context, id, eventID int64) error {
	db := DBFromContext(ctx, r.db).WithContext(ctx)
	locking := clause.Locking{Strength: clause.LockingStrengthUpdate}
	var latest []int64
	// Without the hint, a small table can get a primary key scan that locks its newest rows.
	if err := db.Clauses(locking).Table("audit_events FORCE INDEX (idx_audit_entity)").
		Where("entity_type = ? AND entity_id = ? AND action = ?", models.AuditEntityStory, id, models.AuditActionDelete).
		Order("id DESC").Limit(1).Pluck("id", &latest).Error; err != nil {
		return ParseDBError(auditDBError(err))
	}
	if len(latest) == 0 || latest[0] != eventID {
		return ErrDeleteEventMismatch
	}
	return nil
}

// RecordingUpdate describes a newly processed recording. Action records
// whether it was uploaded or generated.
type RecordingUpdate struct {
	ActorUserID *int64
	Action      models.AuditAction

	VoiceID         int64
	AudioFile       string
	DurationSeconds float64
	// KeepExisting returns ErrDuplicateKey if the voice already has a
	// recording of the story.
	KeepExisting bool
}

// SaveRecording stores the recording of story id by a voice, replacing that
// voice's previous one, and records the audit event atomically. It returns
// the revision it left. Inside a caller's transaction the story stays locked
// until that transaction commits, so the caller can publish the file before
// commit in row-lock order.
func (r *StoryRepository) SaveRecording(ctx context.Context, id int64, u RecordingUpdate) (int64, error) {
	return r.withAudit(ctx, id, u.Action, u.ActorUserID, nil, func(ctx context.Context, before *storyAuditRow) error {
		if before.DeletedAt != nil {
			return &StoryDeletedError{ID: id, DeletedAt: *before.DeletedAt}
		}
		db := DBFromContext(ctx, r.db).WithContext(ctx)
		if !u.KeepExisting {
			db = db.Clauses(clause.OnConflict{UpdateAll: true})
		}
		return ParseDBError(db.Create(&models.StoryRecording{
			StoryID: id, VoiceID: u.VoiceID, AudioFile: u.AudioFile, DurationSeconds: &u.DurationSeconds,
		}).Error)
	})
}

// DeleteRecording removes the recording of story id by voiceID and records
// the audit event atomically, with the story locked as in SaveRecording. It
// returns the audio file and the revision it left, or ErrNotFound.
func (r *StoryRepository) DeleteRecording(ctx context.Context, id, voiceID int64, actorUserID *int64) (string, int64, error) {
	var recording models.StoryRecording
	revision, err := r.withAudit(ctx, id, models.AuditActionAudio, actorUserID, nil, func(ctx context.Context, before *storyAuditRow) error {
		if before.DeletedAt != nil {
			return &StoryDeletedError{ID: id, DeletedAt: *before.DeletedAt}
		}
		db := DBFromContext(ctx, r.db).WithContext(ctx)
		if err := db.Take(&recording, "story_id = ? AND voice_id = ?", id, voiceID).Error; err != nil {
			return ParseDBError(err)
		}
		return ParseDBError(db.Delete(&recording).Error)
	})
	return recording.AudioFile, revision, err
}

// ExpireStoriesPastEndDate marks active stories whose end_date has passed as
// expired and returns the number of stories updated. "Passed" uses the local
// calendar date; CURDATE() would use the session's UTC date.
// GORM automatically excludes soft-deleted records (deleted_at IS NULL).
func (r *StoryRepository) ExpireStoriesPastEndDate(ctx context.Context) (int64, error) {
	var count int64
	err := r.inTx(ctx, func(ctx context.Context) error {
		db := DBFromContext(ctx, r.db).WithContext(ctx)
		var ids []int64
		if err := db.Model(&models.Story{}).Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Where("status = ?", models.StoryStatusActive).Where("end_date < ?", time.Now().Format(time.DateOnly)).
			Order("id").Pluck("id", &ids).Error; err != nil {
			return ParseDBError(err)
		}
		if len(ids) == 0 {
			return nil
		}
		if err := db.Model(&models.Story{}).Where("id IN ?", ids).
			Updates(map[string]any{"status": models.StoryStatusExpired, "revision": gorm.Expr("revision + 1")}).Error; err != nil {
			return ParseDBError(err)
		}
		changes, err := auditChanges(map[string]any{"status": models.StoryStatusActive},
			map[string]any{"status": models.StoryStatusExpired})
		if err != nil {
			return err
		}
		events := make([]models.AuditEvent, len(ids))
		for i, id := range ids {
			events[i] = models.AuditEvent{
				EntityType: models.AuditEntityStory, EntityID: id, Action: models.AuditActionExpire, Changes: changes,
			}
		}
		if err := insertAuditEvents(ctx, events); err != nil {
			return err
		}
		count = int64(len(ids))
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

var storyFieldMapping = FieldMapping{
	"id":          {Column: "stories.id", Type: filterInteger},
	"title":       {Column: "stories.title", Type: filterString},
	"text":        {Column: "stories.text", Type: filterString},
	"voice_id":    {Column: "stories.voice_id", Type: filterInteger, Nullable: true},
	"has_audio":   {Column: "EXISTS (SELECT 1 FROM story_recordings r WHERE r.story_id = stories.id)", Type: filterPresence},
	"recorded_by": {Column: "(SELECT r.voice_id FROM story_recordings r WHERE r.story_id = stories.id)", Type: filterMember},
	"status":      {Column: "stories.status", Type: filterEnum, Enum: []string{string(models.StoryStatusDraft), string(models.StoryStatusActive), string(models.StoryStatusExpired)}},
	"start_date":  {Column: "stories.start_date", Type: filterDate},
	"end_date":    {Column: "stories.end_date", Type: filterDate},
	"weekdays":    {Column: "stories.weekdays", Type: filterBitmask},
	"is_breaking": {Column: "stories.is_breaking", Type: filterBoolean},
	"external_id": {Column: "stories.external_id", Type: filterString, Nullable: true},
	"created_at":  {Column: "stories.created_at", Type: filterDateTime},
	"updated_at":  {Column: "stories.updated_at", Type: filterDateTime},
	"deleted_at":  {Column: "stories.deleted_at", Type: filterDateTime, Nullable: true},
}

var storySearchFields = []string{"stories.title", "stories.text"}

// List retrieves stories with filtering, sorting, and pagination.
// query.Trashed controls inclusion of soft-deleted stories.
func (r *StoryRepository) List(ctx context.Context, query *ListQuery) (*ListResult[models.Story], error) {
	db := preloadRecordings(r.db.WithContext(ctx).Model(&models.Story{}))
	db = ApplySoftDeleteFilter(db, query.Trashed)

	return ApplyListQuery[models.Story](db, query, storyFieldMapping, storySearchFields, []SortField{{Field: "created_at", Direction: SortDesc}, {Field: "id", Direction: SortDesc}}, "Voice")
}

// BulletinStoryData contains the recording of a story by a voice and the
// station-voice of that voice. Generation sets Path to the pinned recording.
type BulletinStoryData struct {
	ID             int64
	Title          string
	IsBreaking     bool
	StationVoiceID int64
	AudioFile      string
	// LastUsedToday is when the station last played the story, by any voice,
	// or nil if it did not today.
	LastUsedToday *time.Time
	Path          string `gorm:"-"`
}

// bulletinRecordings selects what a bulletin on date may play: active
// stories, inside their date range and scheduled for date's weekday, once
// per recording (r) and station whose station-voice (sv) reads it.
func bulletinRecordings(db *gorm.DB, date time.Time) *gorm.DB {
	// time.Weekday is always in range [0,6], safe to convert to uint8.
	weekdayBit := 1 << uint8(date.Weekday()) // #nosec G115

	// A date string avoids timezone conversion in MySQL DATE comparisons.
	dateStr := date.Format(time.DateOnly)

	return db.Model(&models.Story{}).
		Joins("JOIN story_recordings r ON r.story_id = stories.id").
		Joins("JOIN station_voices sv ON sv.voice_id = r.voice_id").
		Where("stories.status = ?", models.StoryStatusActive).
		Where("stories.start_date <= ?", dateStr).
		Where("stories.end_date >= ?", dateStr).
		Where("stories.weekdays & ? > 0", weekdayBit)
}

// GetRecordingsForBulletin returns every recording a bulletin of the station
// on date may play, by story priority. A story recorded by several voices of
// the station is in it once per voice.
//
// Breaking stories take priority, then unused stories, then least recently used.
// Breaking and unused stories prefer newer start dates; remaining ties are random.
// Usage is tracked per station from midnight in date's location.
func (r *StoryRepository) GetRecordingsForBulletin(ctx context.Context, stationID int64, date time.Time) ([]BulletinStoryData, error) {
	var stories []BulletinStoryData

	todayLocal := startOfDay(date)

	// NULL marks stories unused by this station since local midnight.
	lastUsedSubquery := `(
		SELECT MAX(b.created_at)
		FROM bulletin_stories bs
		JOIN bulletins b ON bs.bulletin_id = b.id
		WHERE bs.story_id = stories.id
		  AND b.station_id = ?
		  AND b.created_at >= ?
	)`

	err := bulletinRecordings(r.db.WithContext(ctx), date).
		Select("stories.id, stories.title, stories.is_breaking, r.audio_file, "+
			"sv.id AS station_voice_id, "+lastUsedSubquery+" as last_used_today", stationID, todayLocal).
		Where("sv.station_id = ?", stationID).
		Order("stories.is_breaking DESC, CASE WHEN stories.is_breaking = 1 THEN stories.start_date END DESC, last_used_today IS NULL DESC, CASE WHEN last_used_today IS NULL THEN stories.start_date END DESC, last_used_today ASC, RAND()").
		Find(&stories).Error

	if err != nil {
		return nil, ParseDBError(err)
	}

	return stories, nil
}
