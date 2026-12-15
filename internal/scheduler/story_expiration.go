// Package scheduler provides background task scheduling services for the Babbel API.
package scheduler

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// StoryExpirationService expires active stories past their end date.
type StoryExpirationService struct {
	repo   *repository.StoryRepository
	runner *runner
}

// NewStoryExpirationService returns a stopped expiration service.
// Call [StoryExpirationService.Start] to begin hourly checks.
func NewStoryExpirationService(db *gorm.DB) *StoryExpirationService {
	s := &StoryExpirationService{
		repo: repository.NewStoryRepository(db),
	}
	s.runner = newRunner("story expiration service", time.Hour, 30*time.Second, s.expireStories)
	return s
}

// Start runs expiration immediately and then every hour in a background
// goroutine.
func (s *StoryExpirationService) Start() {
	logger.Info("Starting story expiration service (runs hourly)")
	s.runner.Start()
}

// Stop gracefully shuts down the expiration service.
func (s *StoryExpirationService) Stop() {
	s.runner.Stop()
}

// expireStories marks active stories past end_date as expired.
// Draft stories are not activated automatically because publication remains an
// editorial decision. The runner logs a returned error.
func (s *StoryExpirationService) expireStories(ctx context.Context) error {
	logger.Info("Running story expiration check...")

	count, err := s.repo.ExpireStoriesPastEndDate(ctx)
	if err != nil {
		return fmt.Errorf("expire stories: %w", err)
	}

	if count > 0 {
		logger.Info("Expired stories past their end date", "count", count)
	}
	return nil
}
