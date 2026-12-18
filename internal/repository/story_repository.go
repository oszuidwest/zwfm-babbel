package repository

import (
	"cmp"
	"context"
	"errors"
	"strconv"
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

// GetByID loads a story with its associated voice.
func (r *StoryRepository) GetByID(ctx context.Context, id int64) (*models.Story, error) {
	return r.GetByIDWithJoins(ctx, id, "Voice")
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

// Update applies non-nil story fields. Changing the voice of a story with audio
// returns ErrStoryHasAudio, because that audio was made in the old voice. A
// date that puts the end before the start, with the other date as stored under
// the row lock, returns ErrStoryDateOrder.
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
		if u.VoiceID != nil && before.VoiceID != nil && *before.VoiceID != *u.VoiceID && before.hasAudio() {
			return ErrStoryHasAudio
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

// StoryAudioUpdate describes newly processed story audio. Action records
// whether it was uploaded or generated.
type StoryAudioUpdate struct {
	ActorUserID *int64
	Action      models.AuditAction

	AudioFile       string
	DurationSeconds float64
	// KeepExisting returns ErrStoryHasAudio if the story already has audio.
	KeepExisting bool
	// VoiceID, if set, is the voice heard in the audio and becomes the story's voice.
	VoiceID *int64
}

// UpdateAudio updates the row and records the audit event atomically, and
// returns the revision it left. The new audio supersedes a separate recording
// by its voice, which it removes. Inside a caller's transaction the row stays
// locked until that transaction commits, so the caller can publish the file
// before commit in row-lock order.
func (r *StoryRepository) UpdateAudio(ctx context.Context, id int64, u StoryAudioUpdate) (int64, error) {
	return r.withAudit(ctx, id, u.Action, u.ActorUserID, nil, func(ctx context.Context, before *storyAuditRow) error {
		if u.KeepExisting && before.hasAudio() {
			return ErrStoryHasAudio
		}
		voiceID := cmp.Or(u.VoiceID, before.VoiceID)
		if err := r.UpdateByID(ctx, id, map[string]any{
			"audio_file":       u.AudioFile,
			"duration_seconds": u.DurationSeconds,
			"voice_id":         voiceID,
		}); err != nil || voiceID == nil {
			return err
		}
		err := DBFromContext(ctx, r.db).WithContext(ctx).
			Delete(&models.StoryRecording{StoryID: id, VoiceID: *voiceID}).Error
		return ParseDBError(err)
	})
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
	"id":               {Column: "stories.id", Type: filterInteger},
	"title":            {Column: "stories.title", Type: filterString},
	"text":             {Column: "stories.text", Type: filterString},
	"voice_id":         {Column: "stories.voice_id", Type: filterInteger, Nullable: true},
	"audio_url":        {Column: "stories.audio_file", Type: filterString},
	"has_audio":        {Column: "(COALESCE(stories.audio_file, '') != '')", Type: filterPresence},
	"status":           {Column: "stories.status", Type: filterEnum, Enum: []string{string(models.StoryStatusDraft), string(models.StoryStatusActive), string(models.StoryStatusExpired)}},
	"start_date":       {Column: "stories.start_date", Type: filterDate},
	"end_date":         {Column: "stories.end_date", Type: filterDate},
	"duration_seconds": {Column: "stories.duration_seconds", Type: filterNumber, Nullable: true},
	"weekdays":         {Column: "stories.weekdays", Type: filterBitmask},
	"is_breaking":      {Column: "stories.is_breaking", Type: filterBoolean},
	"external_id":      {Column: "stories.external_id", Type: filterString, Nullable: true},
	"created_at":       {Column: "stories.created_at", Type: filterDateTime},
	"updated_at":       {Column: "stories.updated_at", Type: filterDateTime},
	"deleted_at":       {Column: "stories.deleted_at", Type: filterDateTime, Nullable: true},
}

var storySearchFields = []string{"title", "text"}

// List retrieves stories with filtering, sorting, and pagination.
// query.Trashed controls inclusion of soft-deleted stories.
func (r *StoryRepository) List(ctx context.Context, query *ListQuery) (*ListResult[models.Story], error) {
	db := r.db.WithContext(ctx).Model(&models.Story{})
	db = ApplySoftDeleteFilter(db, query.Trashed)

	filtered := *query
	filtered.Filters = nil
	for _, filter := range query.Filters {
		if filter.Field != needsRecordingByField {
			filtered.Filters = append(filtered.Filters, filter)
			continue
		}
		voiceID, err := needsRecordingVoice(filter)
		if err != nil {
			return nil, err
		}
		today := time.Now().Format(time.DateOnly)
		db = db.Where(needsRecordingCondition,
			[]models.StoryStatus{models.StoryStatusDraft, models.StoryStatusActive}, today, today, voiceID, voiceID)
	}

	return ApplyListQuery[models.Story](db, &filtered, storyFieldMapping, storySearchFields, []SortField{{Field: "created_at", Direction: SortDesc}, {Field: "id", Direction: SortDesc}}, "Voice")
}

// needsRecordingByField filters the stories a voice still has to record. It
// is a condition on the voice, not a story field, so it takes only equality.
const needsRecordingByField = "needs_recording_by"

// needsRecordingCondition selects the stories that are not deleted, draft or
// active, and scheduled on a date range that includes today, on any weekday
// so a story can be recorded before the days it plays, which the voice has
// not recorded: neither as the story audio nor as a recording of its own.
const needsRecordingCondition = `stories.deleted_at IS NULL
	AND stories.status IN ?
	AND stories.start_date <= ? AND stories.end_date >= ?
	AND NOT (stories.voice_id <=> ? AND COALESCE(stories.audio_file, '') != '')
	AND NOT EXISTS (SELECT 1 FROM story_recordings sr WHERE sr.story_id = stories.id AND sr.voice_id = ?)`

// needsRecordingVoice returns the voice ID of a needs_recording_by filter.
func needsRecordingVoice(filter FilterCondition) (int64, error) {
	invalid := func(code, reason string) error {
		return &InvalidFilterError{Key: filter.Key, Field: filter.Field, Operator: filter.Operator, Code: code, Reason: reason}
	}
	if filter.Operator != FilterEquals {
		return 0, invalid("unsupported", "operator not allowed on this field")
	}
	if len(filter.Values) != 1 {
		return 0, invalid("invalid_format", "expected a single value")
	}
	voiceID, err := strconv.ParseInt(filter.Values[0], 10, 64)
	if err != nil || voiceID < 1 {
		return 0, invalid("invalid_format", "expected a positive integer voice ID")
	}
	return voiceID, nil
}

// BulletinStoryData contains a story selected for a bulletin and the
// station-voice of its voice. Generation sets Path to the pinned recording.
type BulletinStoryData struct {
	ID             int64
	IsBreaking     bool
	VoiceID        int64
	StationVoiceID int64
	AudioFile      string
	Path           string `gorm:"-"`
}

// bulletinEligible narrows a stories query to what a bulletin on date may
// play: active stories with audio, inside their date range and scheduled for
// date's weekday. The caller joins station_voices as sv for the station or
// stations it needs; a voice linked to the station is the last rule.
func bulletinEligible(db *gorm.DB, date time.Time) *gorm.DB {
	// time.Weekday is always in range [0,6], safe to convert to uint8.
	weekdayBit := 1 << uint8(date.Weekday()) // #nosec G115

	// A date string avoids timezone conversion in MySQL DATE comparisons.
	dateStr := date.Format(time.DateOnly)

	return db.
		Where("stories.status = ?", models.StoryStatusActive).
		Where("stories.audio_file != ''").
		Where("stories.start_date <= ?", dateStr).
		Where("stories.end_date >= ?", dateStr).
		Where("stories.weekdays & ? > 0", weekdayBit)
}

// GetStoriesForBulletin selects up to limit stories with the station-voices
// of their voices.
// Eligible stories are active, have audio and a voice linked to the station,
// and are scheduled for date and its weekday.
//
// Breaking stories take priority, then unused stories, then least recently used.
// Breaking and unused stories prefer newer start dates; remaining ties are random.
// Usage is tracked per station from midnight in date's location.
//
// Breaking stories count toward limit. The caller determines playback order.
func (r *StoryRepository) GetStoriesForBulletin(ctx context.Context, stationID int64, date time.Time, limit int) ([]BulletinStoryData, error) {
	db := bulletinEligible(r.db.WithContext(ctx).Model(&models.Story{}), date).
		Joins("JOIN station_voices sv ON sv.station_id = ? AND sv.voice_id = stories.voice_id", stationID)
	return selectForBulletin(db, "stories.voice_id, stories.audio_file", stationID, date, limit)
}

// GetStoriesForVoice is GetStoriesForBulletin for a bulletin read by one
// voice: it selects the eligible stories voiceID recorded, with the same
// priorities, and plays voiceID's recording of each with its station-voice.
func (r *StoryRepository) GetStoriesForVoice(ctx context.Context, stationID, voiceID int64, date time.Time, limit int) ([]BulletinStoryData, error) {
	db := voiceRecordings(bulletinEligible(r.db.WithContext(ctx).Model(&models.Story{}), date), stationID).
		Where("sv.voice_id = ?", voiceID)
	return selectForBulletin(db, "sv.voice_id, COALESCE(sr.audio_file, stories.audio_file) AS audio_file", stationID, date, limit)
}

// RecordingCounts returns, per voice linked to the station, how many stories
// a bulletin on date can play in that voice. Voices without one are left out.
func (r *StoryRepository) RecordingCounts(ctx context.Context, stationID int64, date time.Time) (map[int64]int, error) {
	var rows []struct {
		VoiceID int64
		N       int
	}
	err := voiceRecordings(bulletinEligible(r.db.WithContext(ctx).Model(&models.Story{}), date), stationID).
		Select("sv.voice_id, COUNT(*) AS n").Group("sv.voice_id").Scan(&rows).Error
	if err != nil {
		return nil, ParseDBError(err)
	}
	counts := make(map[int64]int, len(rows))
	for _, row := range rows {
		counts[row.VoiceID] = row.N
	}
	return counts, nil
}

// voiceRecordings joins db, a query on eligible stories, to every voice
// linked to the station (sv) that recorded the story: as its story audio, or
// in a recording of its own (sr). A story with recordings always has story
// audio, so eligibility does not miss one.
func voiceRecordings(db *gorm.DB, stationID int64) *gorm.DB {
	return db.Joins("JOIN station_voices sv ON sv.station_id = ?", stationID).
		Joins("LEFT JOIN story_recordings sr ON sr.story_id = stories.id AND sr.voice_id = sv.voice_id").
		Where("(stories.voice_id = sv.voice_id OR sr.story_id IS NOT NULL)")
}

// selectForBulletin selects up to limit stories of db by bulletin priority,
// with the recording columns, which name voice_id and audio_file.
func selectForBulletin(db *gorm.DB, recording string, stationID int64, date time.Time, limit int) ([]BulletinStoryData, error) {
	// NULL marks stories unused by this station since local midnight.
	lastUsedSubquery := `(
		SELECT MAX(b.created_at)
		FROM bulletin_stories bs
		JOIN bulletins b ON bs.bulletin_id = b.id
		WHERE bs.story_id = stories.id
		  AND b.station_id = ?
		  AND b.created_at >= ?
	)`

	var stories []BulletinStoryData
	err := db.Select("stories.id, stories.is_breaking, "+recording+", "+
		"sv.id AS station_voice_id, "+lastUsedSubquery+" as last_used_today", stationID, startOfDay(date)).
		Order("stories.is_breaking DESC, CASE WHEN stories.is_breaking = 1 THEN stories.start_date END DESC, last_used_today IS NULL DESC, CASE WHEN last_used_today IS NULL THEN stories.start_date END DESC, last_used_today ASC, RAND()").
		Limit(limit).
		Find(&stories).Error
	if err != nil {
		return nil, ParseDBError(err)
	}
	return stories, nil
}
