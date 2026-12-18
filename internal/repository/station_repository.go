package repository

import (
	"context"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/gorm"
)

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

// Create inserts a new station and returns the created record. A nil
// mixVoices takes the default.
func (r *StationRepository) Create(ctx context.Context, name string, mixVoices *bool) (*models.Station, error) {
	station := &models.Station{Name: name, MixVoices: mixVoices}

	db := DBFromContext(ctx, r.db)
	if err := db.WithContext(ctx).Create(station).Error; err != nil {
		return nil, ParseDBError(err)
	}

	return station, nil
}

// SetFormat replaces a station's format.
func (r *StationRepository) SetFormat(ctx context.Context, id int64, format *models.Format) error {
	return r.UpdateByID(ctx, id, &models.Station{Format: format})
}

// Update sets a station's name, and mix_voices unless it is nil.
func (r *StationRepository) Update(ctx context.Context, id int64, name string, mixVoices *bool) error {
	return r.UpdateByID(ctx, id, &models.Station{Name: name, MixVoices: mixVoices})
}

// Roster returns the station's voice roster by weekday, with voice names.
func (r *StationRepository) Roster(ctx context.Context, stationID int64) ([]models.RosterEntry, error) {
	entries := []models.RosterEntry{}
	err := DBFromContext(ctx, r.db).WithContext(ctx).Table("station_voice_roster r").
		Select("r.weekday, r.voice_id, v.name AS voice_name").
		Joins("JOIN voices v ON v.id = r.voice_id").
		Where("r.station_id = ?", stationID).Order("r.weekday").Scan(&entries).Error
	return entries, ParseDBError(err)
}

// ReplaceRoster replaces the station's voice roster in one transaction. The
// primary key refuses a weekday given twice, and the foreign key a voice
// that is not linked to the station.
func (r *StationRepository) ReplaceRoster(ctx context.Context, stationID int64, entries []models.RosterEntry) error {
	return NewTxManager(DBFromContext(ctx, r.db)).WithTransaction(ctx, func(ctx context.Context) error {
		db := DBFromContext(ctx, r.db).WithContext(ctx)
		if err := db.Exec("DELETE FROM station_voice_roster WHERE station_id = ?", stationID).Error; err != nil || len(entries) == 0 {
			return ParseDBError(err)
		}
		rows := make([]map[string]any, len(entries))
		for i, entry := range entries {
			rows[i] = map[string]any{"station_id": stationID, "weekday": entry.Weekday, "voice_id": entry.VoiceID}
		}
		return ParseDBError(db.Table("station_voice_roster").Create(rows).Error)
	})
}

var stationFieldMapping = FieldMapping{
	"id":         {Column: "id", Type: filterInteger},
	"name":       {Column: "name", Type: filterString},
	"created_at": {Column: "created_at", Type: filterDateTime},
	"updated_at": {Column: "updated_at", Type: filterDateTime},
}

var stationSearchFields = []string{"name"}

// List retrieves a paginated list of stations with filtering, sorting, and search.
func (r *StationRepository) List(ctx context.Context, query *ListQuery) (*ListResult[models.Station], error) {
	db := r.db.WithContext(ctx).Model(&models.Station{})
	return ApplyListQuery[models.Station](db, query, stationFieldMapping, stationSearchFields, []SortField{{Field: "name", Direction: SortAsc}})
}

// StationStatus is one station's state for monitoring.
type StationStatus struct {
	ID   int64
	Name string
	// Eligible counts the stories a bulletin on the given date can choose
	// from, by the rules of [StoryRepository.GetStoriesForBulletin]. For a
	// station that keeps each bulletin to one voice it is the most stories
	// one linked voice recorded, by [StoryRepository.RecordingCounts].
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
	perVoice := bulletinEligible(r.db.Model(&models.Story{}), date).
		Select("sv.station_id, COUNT(*) AS n").
		Joins("JOIN " + storyTakes + " ON takes.story_id = stories.id").
		Joins("JOIN station_voices sv ON sv.voice_id = takes.voice_id").
		Group("sv.station_id, sv.voice_id")
	latest := r.db.Model(&models.Bulletin{}).
		Select("station_id, MAX(created_at) AS at").
		Group("station_id")

	var statuses []StationStatus
	err := r.db.WithContext(ctx).Model(&models.Station{}).
		Select("stations.id, stations.name, COALESCE(IF(stations.mix_voices, e.n, v.n), 0) AS eligible, b.at AS last_bulletin_at").
		Joins("LEFT JOIN (?) e ON e.station_id = stations.id", eligible).
		Joins("LEFT JOIN (SELECT station_id, MAX(n) AS n FROM (?) p GROUP BY station_id) v ON v.station_id = stations.id", perVoice).
		Joins("LEFT JOIN (?) b ON b.station_id = stations.id", latest).
		Order("stations.id").
		Scan(&statuses).Error
	if err != nil {
		return nil, ParseDBError(err)
	}
	return statuses, nil
}
