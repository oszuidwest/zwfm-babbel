package repository

import (
	"context"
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

// Create inserts a new station and returns the created record.
func (r *StationRepository) Create(ctx context.Context, name string, maxStories int, pauseSeconds float64) (*models.Station, error) {
	station := &models.Station{
		Name:               name,
		MaxStoriesPerBlock: maxStories,
		PauseSeconds:       pauseSeconds,
	}

	db := DBFromContext(ctx, r.db)
	if err := db.WithContext(ctx).Create(station).Error; err != nil {
		return nil, ParseDBError(err)
	}

	return station, nil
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
	QueuedJobs     int
	LastBulletinAt *time.Time
}

// Statuses returns every station's monitoring state for a bulletin on date,
// ordered by ID, in one query.
func (r *StationRepository) Statuses(ctx context.Context, date time.Time) ([]StationStatus, error) {
	eligible := bulletinEligible(r.db.Model(&models.Story{}), date).
		Select("sv.station_id, COUNT(*) AS n").
		Joins("JOIN station_voices sv ON sv.voice_id = stories.voice_id").
		Group("sv.station_id")
	queued := r.db.Model(&models.BulletinJob{}).
		Select("station_id, COUNT(*) AS n").
		Where("status = ?", models.BulletinJobQueued).
		Group("station_id")
	latest := r.db.Model(&models.Bulletin{}).
		Select("station_id, MAX(created_at) AS at").
		Group("station_id")

	var statuses []StationStatus
	err := r.db.WithContext(ctx).Model(&models.Station{}).
		Select("stations.id, stations.name, COALESCE(e.n, 0) AS eligible, COALESCE(q.n, 0) AS queued_jobs, b.at AS last_bulletin_at").
		Joins("LEFT JOIN (?) e ON e.station_id = stations.id", eligible).
		Joins("LEFT JOIN (?) q ON q.station_id = stations.id", queued).
		Joins("LEFT JOIN (?) b ON b.station_id = stations.id", latest).
		Order("stations.id").
		Scan(&statuses).Error
	if err != nil {
		return nil, ParseDBError(err)
	}
	return statuses, nil
}
