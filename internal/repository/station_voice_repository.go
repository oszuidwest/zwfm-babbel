package repository

import (
	"context"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// StationVoiceUpdate contains optional fields for updating a station-voice relationship.
// Nil pointer fields are not updated.
type StationVoiceUpdate struct {
	StationID  *int64   `gorm:"column:station_id"`
	VoiceID    *int64   `gorm:"column:voice_id"`
	MixPoint   *float64 `gorm:"column:mix_point"`
	BedLoop    *bool    `gorm:"column:bed_loop"`
	BedFadeOut *float64 `gorm:"column:bed_fade_out"`
}

// StationVoiceRepository provides station-voice relationship data access using GORM.
type StationVoiceRepository struct {
	*GormRepository[models.StationVoice]
}

// NewStationVoiceRepository returns a station-voice repository backed by db.
func NewStationVoiceRepository(db *gorm.DB) *StationVoiceRepository {
	return &StationVoiceRepository{
		GormRepository: NewGormRepository[models.StationVoice](db),
	}
}

// Create inserts the station, voice, mix point and bed options of
// stationVoice and reloads it with its station and voice associations.
func (r *StationVoiceRepository) Create(ctx context.Context, fields models.StationVoice) (*models.StationVoice, error) {
	stationVoice := &models.StationVoice{
		StationID:  fields.StationID,
		VoiceID:    fields.VoiceID,
		MixPoint:   fields.MixPoint,
		BedLoop:    fields.BedLoop,
		BedFadeOut: fields.BedFadeOut,
	}

	db := DBFromContext(ctx, r.db)
	if err := db.WithContext(ctx).Create(stationVoice).Error; err != nil {
		return nil, ParseDBError(err)
	}

	if err := db.WithContext(ctx).Joins("Station").Joins("Voice").First(stationVoice, stationVoice.ID).Error; err != nil {
		return nil, ParseDBError(err)
	}

	return stationVoice, nil
}

// GetByID loads a station-voice relationship with its station and voice.
func (r *StationVoiceRepository) GetByID(ctx context.Context, id int64) (*models.StationVoice, error) {
	return r.GetByIDWithJoins(ctx, id, "Station", "Voice")
}

// GetForUpdate loads a station-voice relationship without its station and
// voice and locks the row. The caller must use a transaction.
func (r *StationVoiceRepository) GetForUpdate(ctx context.Context, id int64) (*models.StationVoice, error) {
	var stationVoice models.StationVoice
	db := DBFromContext(ctx, r.db)
	if err := db.WithContext(ctx).Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).First(&stationVoice, id).Error; err != nil {
		return nil, ParseDBError(err)
	}
	return &stationVoice, nil
}

// Update applies non-nil station-voice fields.
func (r *StationVoiceRepository) Update(ctx context.Context, id int64, u *StationVoiceUpdate) error {
	return updateFields(ctx, id, u, r.UpdateByID)
}

// IsCombinationTaken reports whether a station-voice combination is already in use.
func (r *StationVoiceRepository) IsCombinationTaken(ctx context.Context, stationID, voiceID int64, excludeID *int64) (bool, error) {
	var count int64

	db := DBFromContext(ctx, r.db)
	query := db.WithContext(ctx).
		Model(&models.StationVoice{}).
		Where("station_id = ? AND voice_id = ?", stationID, voiceID)

	if excludeID != nil {
		query = query.Where("id != ?", *excludeID)
	}

	if err := query.Count(&count).Error; err != nil {
		return false, ParseDBError(err)
	}

	return count > 0, nil
}

// UpdateAudio updates the audio file reference for a station-voice relationship.
func (r *StationVoiceRepository) UpdateAudio(ctx context.Context, id int64, audioFile string) error {
	return r.UpdateByID(ctx, id, map[string]any{"audio_file": audioFile})
}

// UpdateSegment records the intro or outro file of a station-voice and its
// duration. An empty file with a nil duration clears the segment.
func (r *StationVoiceRepository) UpdateSegment(ctx context.Context, id int64, segment models.Segment, file string, duration *float64) error {
	return r.UpdateByID(ctx, id, map[string]any{
		string(segment) + "_file":             file,
		string(segment) + "_duration_seconds": duration,
	})
}

var stationVoiceFieldMapping = FieldMapping{
	"id":         {Column: "station_voices.id", Type: filterInteger},
	"station_id": {Column: "station_voices.station_id", Type: filterInteger},
	"voice_id":   {Column: "station_voices.voice_id", Type: filterInteger},
	"audio_url":  {Column: "station_voices.audio_file", Type: filterString},
	"has_audio":  {Column: "(COALESCE(station_voices.audio_file, '') != '')", Type: filterPresence},
	"mix_point":  {Column: "station_voices.mix_point", Type: filterNumber},
	"created_at": {Column: "station_voices.created_at", Type: filterDateTime},
	"updated_at": {Column: "station_voices.updated_at", Type: filterDateTime},
}

// List retrieves a paginated list of station-voice relationships with their
// associated stations and voices.
func (r *StationVoiceRepository) List(ctx context.Context, query *ListQuery) (*ListResult[models.StationVoice], error) {
	db := r.db.WithContext(ctx).
		Model(&models.StationVoice{}).
		Joins("Station").
		Joins("Voice")

	return ApplyListQuery[models.StationVoice](db, query, stationVoiceFieldMapping, nil, []SortField{{Field: "id", Direction: SortAsc}})
}
