//go:build integration

package services

import (
	"errors"
	"strings"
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
		{
			name: "station with an asset",
			run: func(t *testing.T, db *gorm.DB) error {
				station := createTestStation(t, db)
				assets := repository.NewAssetRepository(db)
				asset := &models.Asset{Slot: "sting", Kind: models.AssetSound, File: "sting.wav", DurationSeconds: 2}
				if _, err := assets.Save(t.Context(), models.AssetScopeStation, station.ID, asset); err != nil {
					t.Fatal(err)
				}
				return NewStationService(repository.NewStationRepository(db), assets).Delete(t.Context(), station.ID)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.run(t, testutil.OpenIntegrationTx(t))
			conflict, ok := errors.AsType[*apperrors.ConflictError](err)
			if !ok || !strings.HasSuffix(conflict.Code, ".has_dependencies") || !errors.Is(err, repository.ErrForeignKeyViolation) {
				t.Fatalf("Delete() = %v, want a dependency error wrapping ErrForeignKeyViolation", err)
			}
		})
	}
}

// The unique key, not a lookup before the insert, refuses a second voice with
// the same name, also in another case.
func TestVoiceNameIsUnique(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	name := createNamedVoice(t, db, t.Name()).Name
	_, err := NewVoiceService(repository.NewVoiceRepository(db)).Create(t.Context(), strings.ToUpper(name), nil)
	if dup, ok := errors.AsType[*apperrors.DuplicateError](err); !ok || dup.Field != "name" || !errors.Is(err, repository.ErrDuplicateKey) {
		t.Fatalf("Create() = %v, want a duplicate name from the unique key", err)
	}
}
