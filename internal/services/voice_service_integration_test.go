//go:build integration

package services

import (
	"errors"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"gorm.io/gorm"
)

// The foreign keys must refuse deleting a voice or station that a row still
// references, instead of losing the reference or removing the row with it.
func TestDeleteRefusesReferencedRow(t *testing.T) {
	addStationVoice := func(t *testing.T, db *gorm.DB, stationID, voiceID int64) {
		t.Helper()
		if err := db.Create(&models.StationVoice{StationID: stationID, VoiceID: voiceID}).Error; err != nil {
			t.Fatal(err)
		}
	}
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
				station, voice := createTestStation(t, db), createNamedVoice(t, db, t.Name())
				addStationVoice(t, db, station.ID, voice.ID)
				return NewVoiceService(repository.NewVoiceRepository(db)).Delete(t.Context(), voice.ID)
			},
		},
		{
			name: "station given a voice",
			run: func(t *testing.T, db *gorm.DB) error {
				station, voice := createTestStation(t, db), createNamedVoice(t, db, t.Name())
				addStationVoice(t, db, station.ID, voice.ID)
				service := NewStationService(repository.NewStationRepository(db), repository.NewAssetRepository(db))
				return service.Delete(t.Context(), station.ID)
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
