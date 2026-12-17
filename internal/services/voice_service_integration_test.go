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
		// arrange creates the referencing row and returns the delete.
		arrange func(t *testing.T, db *gorm.DB) func() error
	}{
		{
			name: "story assigned to voice",
			arrange: func(t *testing.T, db *gorm.DB) func() error {
				voice := createNamedVoice(t, db, t.Name())
				createAudioIntegrationStory(t, db, &voice.ID)
				return func() error { return NewVoiceService(repository.NewVoiceRepository(db)).Delete(t.Context(), voice.ID) }
			},
		},
		{
			name: "voice added to station",
			arrange: func(t *testing.T, db *gorm.DB) func() error {
				station, voice := createTestStation(t, db), createNamedVoice(t, db, t.Name())
				addStationVoice(t, db, station.ID, voice.ID)
				return func() error { return NewVoiceService(repository.NewVoiceRepository(db)).Delete(t.Context(), voice.ID) }
			},
		},
		{
			name: "station given a voice",
			arrange: func(t *testing.T, db *gorm.DB) func() error {
				station, voice := createTestStation(t, db), createNamedVoice(t, db, t.Name())
				addStationVoice(t, db, station.ID, voice.ID)
				return func() error {
					return NewStationService(repository.NewStationRepository(db), repository.NewAssetRepository(db)).Delete(t.Context(), station.ID)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.arrange(t, testutil.OpenIntegrationDB(t))()
			if _, ok := errors.AsType[*apperrors.DependencyError](err); !ok {
				t.Fatalf("Delete() = %v, want a dependency error", err)
			}
		})
	}
}
