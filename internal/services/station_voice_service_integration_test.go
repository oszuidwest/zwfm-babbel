//go:build integration

package services

import (
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/gorm"
)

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
	if _, inTx := db.Statement.ConnPool.(gorm.TxCommitter); inTx {
		return voice // The test rolls back the transaction.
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
