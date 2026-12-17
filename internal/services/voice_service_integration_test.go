//go:build integration

package services

import (
	"errors"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"gorm.io/gorm"
)

// The foreign keys must refuse deleting a voice or station that a row still
// references, instead of losing the reference or removing the row with it.
func TestDeleteRefusesReferencedRow(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T, db *gorm.DB) error
	}{
		{
			name: "story assigned to voice",
			run: func(t *testing.T, db *gorm.DB) error {
				voice := createNamedVoice(t, db, t.Name())
				createAudioIntegrationStory(t, db, &voice.ID)
				return NewVoiceService(repository.NewVoiceRepository(db)).Delete(t.Context(), voice.ID)
			},
		},
		{
			name: "voice added to station",
			run: func(t *testing.T, db *gorm.DB) error {
				stationVoice := createStationVoiceFixture(t, db)
				return NewVoiceService(repository.NewVoiceRepository(db)).Delete(t.Context(), stationVoice.VoiceID)
			},
		},
		{
			name: "station given a voice",
			run: func(t *testing.T, db *gorm.DB) error {
				stationVoice := createStationVoiceFixture(t, db)
				service := NewStationService(repository.NewStationRepository(db), repository.NewAssetRepository(db))
				return service.Delete(t.Context(), stationVoice.StationID)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.run(t, testutil.OpenIntegrationDB(t))
			if _, ok := errors.AsType[*apperrors.DependencyError](err); !ok || !errors.Is(err, repository.ErrForeignKeyViolation) {
				t.Fatalf("Delete() = %v, want a dependency error wrapping ErrForeignKeyViolation", err)
			}
		})
	}
}
