package monitoring

import (
	"context"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"gorm.io/gorm"
)

// Stations returns a reader of every station with its eligible stories for
// now, queued jobs and the age of its latest bulletin.
func Stations(db *gorm.DB) func(ctx context.Context) ([]Station, error) {
	repo := repository.NewStationRepository(db)
	return func(ctx context.Context) ([]Station, error) {
		// The same day a bulletin generated now would use.
		now := time.Now()
		statuses, err := repo.Statuses(ctx, now)
		if err != nil {
			return nil, err
		}
		stations := make([]Station, 0, len(statuses))
		for _, s := range statuses {
			age := int64(-1)
			if s.LastBulletinAt != nil {
				age = max(0, int64(now.Sub(*s.LastBulletinAt).Seconds()))
			}
			stations = append(stations, Station{ID: s.ID, Name: s.Name, Eligible: s.Eligible, QueuedJobs: s.QueuedJobs, LastBulletinAge: age})
		}
		return stations, nil
	}
}
