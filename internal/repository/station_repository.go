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

// Create inserts a new station and returns the created record.
func (r *StationRepository) Create(ctx context.Context, name string) (*models.Station, error) {
	station := &models.Station{Name: name}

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

// Rename sets a station's name.
func (r *StationRepository) Rename(ctx context.Context, id int64, name string) error {
	return r.UpdateByID(ctx, id, &models.Station{Name: name})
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
	// from: the most that one voice of the station recorded, because one voice
	// reads the whole bulletin.
	Eligible       int
	LastBulletinAt *time.Time
}

// Statuses returns every station's monitoring state for a bulletin on date,
// ordered by ID, in one query.
func (r *StationRepository) Statuses(ctx context.Context, date time.Time) ([]StationStatus, error) {
	perVoice := bulletinRecordings(r.db, date).
		Select("sv.station_id, COUNT(*) AS n").
		Group("sv.station_id, sv.id")
	eligible := r.db.Table("(?) p", perVoice).
		Select("station_id, MAX(n) AS n").
		Group("station_id")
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
