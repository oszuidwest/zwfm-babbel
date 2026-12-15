package repository

import (
	"context"
	"encoding/json"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/gorm"
)

// StationUpdate contains optional fields for updating a station.
// Nil pointer fields are not updated.
type StationUpdate struct {
	Name               *string  `gorm:"column:name"`
	MaxStoriesPerBlock *int     `gorm:"column:max_stories_per_block"`
	PauseSeconds       *float64 `gorm:"column:pause_seconds"`
}

// StationRepository provides station data access using GORM.
type StationRepository struct {
	*GormRepository[models.Station]
}

// NewStationRepository creates a new station repository.
func NewStationRepository(db *gorm.DB) *StationRepository {
	return &StationRepository{
		GormRepository: NewGormRepository[models.Station](db),
	}
}

// Create inserts a new station and returns the created record. A station
// created with a format starts at format revision 1.
func (r *StationRepository) Create(
	ctx context.Context, name string, maxStories int, pauseSeconds float64, format *models.Format,
) (*models.Station, error) {
	station := &models.Station{
		Name:               name,
		MaxStoriesPerBlock: maxStories,
		PauseSeconds:       pauseSeconds,
		Format:             format,
	}
	if format != nil {
		station.FormatRevision = 1
	}

	db := DBFromContext(ctx, r.db)
	if err := db.WithContext(ctx).Create(station).Error; err != nil {
		return nil, ParseDBError(err)
	}

	return station, nil
}

// SetFormat replaces a station's format and returns its new revision.
func (r *StationRepository) SetFormat(ctx context.Context, id int64, format *models.Format) (int, error) {
	doc, err := json.Marshal(format)
	if err != nil {
		return 0, err
	}
	var revision int
	err = DBFromContext(ctx, r.db).WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Table, not Model: the document is already JSON, so the field's
		// serializer must not encode it again.
		result := tx.Table("stations").Where("id = ?", id).
			Updates(map[string]any{"format": string(doc), "format_revision": gorm.Expr("format_revision + 1")})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return ErrNotFound
		}
		// The update holds the row lock, so this reads this write's revision.
		return tx.Table("stations").Where("id = ?", id).Select("format_revision").Scan(&revision).Error
	})
	if err != nil {
		return 0, ParseDBError(err)
	}
	return revision, nil
}

// StationVoiceSlots is the asset kind by slot of one station-voice.
type StationVoiceSlots struct {
	VoiceName string
	Kinds     map[string]string
}

// FormatAssets returns the asset kind by slot of a station and of every
// station-voice a bulletin for it can select, ordered by voice name.
func (r *StationRepository) FormatAssets(ctx context.Context, stationID int64) (map[string]string, []StationVoiceSlots, error) {
	db := DBFromContext(ctx, r.db).WithContext(ctx)
	var stationRows []struct{ Slot, Kind string }
	if err := db.Table("station_assets").Select("slot, kind").Where("station_id = ?", stationID).
		Scan(&stationRows).Error; err != nil {
		return nil, nil, ParseDBError(err)
	}
	station := make(map[string]string, len(stationRows))
	for _, row := range stationRows {
		station[row.Slot] = row.Kind
	}

	var voiceRows []struct {
		ID   int64
		Name string
		Slot *string
		Kind *string
	}
	if err := db.Table("station_voices sv").Select("sv.id, v.name, a.slot, a.kind").
		Joins("JOIN voices v ON v.id = sv.voice_id").
		Joins("LEFT JOIN station_voice_assets a ON a.station_voice_id = sv.id").
		Where("sv.station_id = ?", stationID).Order("v.name, sv.id").
		Scan(&voiceRows).Error; err != nil {
		return nil, nil, ParseDBError(err)
	}
	var voices []StationVoiceSlots
	var lastID int64
	for _, row := range voiceRows {
		if len(voices) == 0 || row.ID != lastID {
			voices = append(voices, StationVoiceSlots{VoiceName: row.Name, Kinds: map[string]string{}})
			lastID = row.ID
		}
		if row.Slot != nil {
			voices[len(voices)-1].Kinds[*row.Slot] = *row.Kind
		}
	}
	return station, voices, nil
}

// Update updates an existing station. Nil pointer fields are skipped.
func (r *StationRepository) Update(ctx context.Context, id int64, u *StationUpdate) error {
	return updateFields(ctx, id, u, r.UpdateByID)
}

var stationFieldMapping = FieldMapping{
	"id":                    {Column: "id", Type: filterInteger},
	"name":                  {Column: "name", Type: filterString},
	"max_stories_per_block": {Column: "max_stories_per_block", Type: filterInteger},
	"pause_seconds":         {Column: "pause_seconds", Type: filterNumber},
	"created_at":            {Column: "created_at", Type: filterDateTime},
	"updated_at":            {Column: "updated_at", Type: filterDateTime},
}

var stationSearchFields = []string{"name"}

// List retrieves a paginated list of stations with filtering, sorting, and search.
func (r *StationRepository) List(ctx context.Context, query *ListQuery) (*ListResult[models.Station], error) {
	db := r.db.WithContext(ctx).Model(&models.Station{})
	return ApplyListQuery[models.Station](db, query, stationFieldMapping, stationSearchFields, []SortField{{Field: "name", Direction: SortAsc}})
}

// IsNameTaken reports whether a station name is already in use.
func (r *StationRepository) IsNameTaken(ctx context.Context, name string, excludeID *int64) (bool, error) {
	return r.IsFieldValueTaken(ctx, "name", name, excludeID)
}

// HasDependencies reports whether the station has any station_voices relationships.
func (r *StationRepository) HasDependencies(ctx context.Context, id int64) (bool, error) {
	return r.HasRelatedRecords(ctx, id, map[string]string{
		"station_voices": "station_id",
	})
}

// StationStatus is one station's state for monitoring.
type StationStatus struct {
	ID   int64
	Name string
	// Eligible counts the stories a bulletin on the given date can choose
	// from, by the rules of [StoryRepository.GetStoriesForBulletin].
	Eligible       int
	LastBulletinAt *time.Time
}

// Statuses returns every station's monitoring state for a bulletin on date,
// ordered by ID, in one query.
func (r *StationRepository) Statuses(ctx context.Context, date time.Time) ([]StationStatus, error) {
	eligible := bulletinEligible(r.db.Model(&models.Story{}), date).
		Select("sv.station_id, COUNT(*) AS n").
		Joins("JOIN station_voices sv ON sv.voice_id = stories.voice_id").
		Group("sv.station_id")
	latest := r.db.Model(&models.Bulletin{}).
		Select("station_id, MAX(created_at) AS at").
		Group("station_id")

	var statuses []StationStatus
	err := r.db.WithContext(ctx).Model(&models.Station{}).
		Select("stations.id, stations.name, COALESCE(e.n, 0) AS eligible, b.at AS last_bulletin_at").
		Joins("LEFT JOIN (?) e ON e.station_id = stations.id", eligible).
		Joins("LEFT JOIN (?) b ON b.station_id = stations.id", latest).
		Order("stations.id").
		Scan(&statuses).Error
	if err != nil {
		return nil, ParseDBError(err)
	}
	return statuses, nil
}
