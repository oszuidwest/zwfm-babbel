//go:build integration

package services

import (
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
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
