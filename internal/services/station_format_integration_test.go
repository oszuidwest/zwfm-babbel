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
// station and counts the write.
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

	_, err := service.SetFormat(t.Context(), station.ID, format)
	validation, ok := errors.AsType[*apperrors.ValidationError](err)
	if !ok || len(validation.Errors) != 1 || validation.Errors[0].Field != "elements[0].slot" || validation.Errors[0].Code != apperrors.CodeNotFound {
		t.Fatalf("SetFormat() without the intro asset error = %v, want elements[0].slot not_found", err)
	}

	if err := db.Exec(`INSERT INTO station_voice_assets (station_voice_id, slot, kind, file, duration_seconds)
		VALUES (?, 'intro', 'speech', ?, 1)`, stationVoice.ID, t.Name()+".wav").Error; err != nil {
		t.Fatal(err)
	}
	for want := 1; want <= 2; want++ {
		stored, err := service.SetFormat(t.Context(), station.ID, format)
		if err != nil || stored.Revision != want {
			t.Fatalf("SetFormat() = %+v, %v; want revision %d", stored, err, want)
		}
	}
	got, err := service.GetFormat(t.Context(), station.ID)
	if err != nil || got.Revision != 2 || got.Format == nil || got.Format.Elements[0].Slot != "intro" {
		t.Fatalf("GetFormat() = %+v, %v; want revision 2 with the stored format", got, err)
	}
	if _, err := service.SetFormat(t.Context(), 1<<30, format); !errors.As(err, new(*apperrors.NotFoundError)) {
		t.Fatalf("SetFormat() on a missing station error = %v, want not found", err)
	}
}

// A station created with a format starts at revision 1.
func TestStationService_CreateWithFormat(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := NewStationService(repository.NewStationRepository(db), repository.NewAssetRepository(db))
	created, err := service.Create(t.Context(), t.Name(), 1,
		&models.Format{Version: 1, Elements: []models.FormatElement{{ID: "s1", Type: models.ElementStory}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Delete(created) })
	if got, err := service.GetFormat(t.Context(), created.ID); err != nil || got.Revision != 1 || got.Format.StoryBlocks() != 1 {
		t.Fatalf("GetFormat() after create = %+v, %v; want revision 1", got, err)
	}
}
