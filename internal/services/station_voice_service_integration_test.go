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

func newStationVoiceTestService(db *gorm.DB) *StationVoiceService {
	return NewStationVoiceService(StationVoiceServiceDeps{
		TxManager:        repository.NewTxManager(db),
		StationVoiceRepo: repository.NewStationVoiceRepository(db),
		StationRepo:      repository.NewStationRepository(db),
		VoiceRepo:        repository.NewVoiceRepository(db),
		AssetRepo:        repository.NewAssetRepository(db),
	})
}

// createStationVoiceFixture links a new station to a new voice.
func createStationVoiceFixture(t *testing.T, db *gorm.DB) models.StationVoice {
	t.Helper()
	stationVoice := models.StationVoice{
		StationID: createNamedStation(t, db, t.Name()+"/linked").ID,
		VoiceID:   createNamedVoice(t, db, t.Name()+"/linked").ID,
	}
	if err := db.Create(&stationVoice).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Delete(&stationVoice).Error; err != nil {
			t.Errorf("delete station-voice: %v", err)
		}
	})
	return stationVoice
}

// createNamedVoice inserts a voice with the given name and deletes it and its
// station-voices on cleanup.
func createNamedVoice(t *testing.T, db *gorm.DB, name string) models.Voice {
	t.Helper()
	voice := models.Voice{Name: name}
	if err := db.Create(&voice).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Where("voice_id = ?", voice.ID).Delete(&models.StationVoice{}).Error; err != nil {
			t.Errorf("delete station-voices: %v", err)
		}
		if err := db.Delete(&voice).Error; err != nil {
			t.Errorf("delete voice: %v", err)
		}
	})
	return voice
}

// A station-voice keeps its station and voice while it has assets, which
// were recorded for that pair.
func TestStationVoiceService_UpdateKeepsThePairOfItsAssets(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := newStationVoiceTestService(db)
	stationVoice := createStationVoiceFixture(t, db)
	other := createNamedVoice(t, db, t.Name()+"/other").ID
	if err := db.Exec(`INSERT INTO station_voice_assets (station_voice_id, slot, kind, file, duration_seconds)
		VALUES (?, 'intro', 'speech', ?, 1)`, stationVoice.ID, t.Name()+".wav").Error; err != nil {
		t.Fatal(err)
	}
	_, err := service.Update(t.Context(), stationVoice.ID, &repository.StationVoiceUpdate{VoiceID: &other})
	if conflict, ok := errors.AsType[*apperrors.ConflictError](err); !ok || conflict.Code != "stationvoice.has_assets" {
		t.Fatalf("Update() with assets error = %v, want stationvoice.has_assets", err)
	}

	if err := db.Exec("DELETE FROM station_voice_assets WHERE station_voice_id = ?", stationVoice.ID).Error; err != nil {
		t.Fatal(err)
	}
	if updated, err := service.Update(t.Context(), stationVoice.ID, &repository.StationVoiceUpdate{VoiceID: &other}); err != nil || updated.VoiceID != other {
		t.Fatalf("Update() without assets = %+v, %v; want voice %d", updated, err, other)
	}
}
