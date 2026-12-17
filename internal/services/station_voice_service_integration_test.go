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

// Delete takes the named slots with the link in one transaction, or nothing
// while the link has a slot it does not name.
func TestStationVoiceService_DeleteWithNamedAssets(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	sv := createStationVoiceFixture(t, db)
	if err := db.Exec(`INSERT INTO station_voice_assets (station_voice_id, slot, kind, file, duration_seconds)
		VALUES (?, 'intro', 'speech', 'i.wav', 1), (?, 'jingle', 'sound', 'j.wav', 1)`, sv.ID, sv.ID).Error; err != nil {
		t.Fatal(err)
	}
	service := NewStationVoiceService(StationVoiceServiceDeps{AssetRepo: repository.NewAssetRepository(db),
		TxManager: repository.NewTxManager(db), StationVoiceRepo: repository.NewStationVoiceRepository(db)})
	err := service.Delete(t.Context(), sv.ID, []string{"intro"})
	var left int64
	db.Table("station_voice_assets").Where("station_voice_id = ?", sv.ID).Count(&left)
	if _, ok := errors.AsType[*apperrors.DependencyError](err); !ok || left != 2 {
		t.Fatalf("Delete(intro) = %v with %d assets left, want a dependency error and 2", err, left)
	}
	if err := service.Delete(t.Context(), sv.ID, []string{"gone", "intro", "jingle"}); err != nil {
		t.Fatalf("Delete(gone, intro, jingle) = %v", err)
	}
	if err := db.First(&models.StationVoice{}, sv.ID).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("station-voice still there: %v", err)
	}
	empty := models.StationVoice{StationID: createNamedStation(t, db, t.Name()+"/empty").ID, VoiceID: sv.VoiceID}
	if err := db.Create(&empty).Error; err != nil {
		t.Fatal(err)
	}
	if err := service.Delete(t.Context(), empty.ID, []string{"intro"}); err != nil {
		t.Fatalf("Delete with only gone slots = %v", err)
	}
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
	return stationVoice
}

// createNamedVoice inserts a voice with the given name and deletes it and its
// station-voices, with their assets, on cleanup.
func createNamedVoice(t *testing.T, db *gorm.DB, name string) models.Voice {
	t.Helper()
	voice := models.Voice{Name: name}
	if err := db.Create(&voice).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Exec(`DELETE a FROM station_voice_assets a JOIN station_voices sv ON sv.id = a.station_voice_id
			WHERE sv.voice_id = ?`, voice.ID).Error; err != nil {
			t.Errorf("delete station-voice assets: %v", err)
		}
		if err := db.Where("voice_id = ?", voice.ID).Delete(&models.StationVoice{}).Error; err != nil {
			t.Errorf("delete station-voices: %v", err)
		}
		if err := db.Delete(&voice).Error; err != nil {
			t.Errorf("delete voice: %v", err)
		}
	})
	return voice
}
