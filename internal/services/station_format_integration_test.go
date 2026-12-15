//go:build integration

package services

import (
	"errors"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
)

// A format write checks required slots on every station-voice of the
// station.
func TestStationService_SetFormat(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := NewStationService(repository.NewStationRepository(db), repository.NewAssetRepository(db))
	station := createTestStation(t, db)
	voice := createNamedVoice(t, db, t.Name())
	stationVoice := models.StationVoice{StationID: station.ID, VoiceID: voice.ID}
	if err := db.Create(&stationVoice).Error; err != nil {
		t.Fatal(err)
	}
	format := &models.Format{Version: 1, Elements: []models.FormatElement{
		{ID: "intro", Type: models.ElementVoice, Scope: models.AssetScopeStationVoice, Slot: "intro"},
		{ID: "s1", Type: models.ElementStory},
	}}

	err := service.SetFormat(t.Context(), station.ID, format)
	validation, ok := errors.AsType[*apperrors.ValidationError](err)
	if !ok || len(validation.Errors) != 1 || validation.Errors[0].Field != "elements[0].slot" || validation.Errors[0].Code != apperrors.CodeNotFound {
		t.Fatalf("SetFormat() without the intro asset error = %v, want elements[0].slot not_found", err)
	}

	if err := db.Exec(`INSERT INTO station_voice_assets (station_voice_id, slot, kind, file, duration_seconds)
		VALUES (?, 'intro', 'speech', ?, 1)`, stationVoice.ID, t.Name()+".wav").Error; err != nil {
		t.Fatal(err)
	}
	if err := service.SetFormat(t.Context(), station.ID, format); err != nil {
		t.Fatal(err)
	}
	got, err := service.GetFormat(t.Context(), station.ID)
	if err != nil || got == nil || got.Elements[0].Slot != "intro" {
		t.Fatalf("GetFormat() = %+v, %v; want the stored format", got, err)
	}
	if err := service.SetFormat(t.Context(), 1<<30, format); !errors.As(err, new(*apperrors.NotFoundError)) {
		t.Fatalf("SetFormat() on a missing station error = %v, want not found", err)
	}
}
