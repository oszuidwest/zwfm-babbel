package services

import (
	"errors"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
)

func TestStoryService_UpdateChecksTargetBeforeReferences(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		err  error
	}{
		{name: "missing story", err: repository.ErrNotFound},
		{name: "deleted story", err: &repository.StoryDeletedError{ID: 99, DeletedAt: time.Now()}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// A voice lookup would panic: an unavailable target must win first.
			service := &StoryService{storyRepo: &fakeStoryRepository{err: tt.err}}
			voiceID := int64(424242)
			_, err := service.Update(t.Context(), 99, &UpdateStoryRequest{VoiceID: &voiceID})
			if errors.Is(tt.err, repository.ErrNotFound) {
				missing, ok := errors.AsType[*apperrors.NotFoundError](err)
				if !ok || missing.Resource != "Story" || missing.ID == nil || *missing.ID != 99 {
					t.Fatalf("Update() error = %v, want Story 99 not found", err)
				}
				return
			}
			if !errors.Is(err, tt.err) {
				t.Fatalf("Update() error = %v, want %v", err, tt.err)
			}
		})
	}
}

// Daylight saving time starts at midnight in Santiago, so 2026-09-06 starts at
// 01:00 there. A parsed and a stored date must both keep their day.
func TestStoryDatesWithoutLocalMidnight(t *testing.T) {
	santiago, err := time.LoadLocation("America/Santiago")
	if err != nil {
		t.Fatal(err)
	}
	local := time.Local
	time.Local = santiago
	t.Cleanup(func() { time.Local = local })

	parsed, err := parseStoryDate("start_date", "2026-09-06")
	if err != nil {
		t.Fatal(err)
	}
	var stored models.Date
	if err := stored.Scan(time.Date(2026, 9, 6, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	for name, date := range map[string]models.Date{"parsed": models.Date(parsed), "stored": stored} {
		if day, err := date.Value(); err != nil || day != "2026-09-06" {
			t.Errorf("%s date = %v, %v; want 2026-09-06", name, day, err)
		}
	}
}
