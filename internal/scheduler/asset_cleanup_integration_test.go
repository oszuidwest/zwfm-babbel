//go:build integration

package scheduler

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

func TestCleanAssetLeftovers(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	station := models.Station{Name: t.Name()}
	voice := models.Voice{Name: t.Name()}
	for _, row := range []any{&station, &voice} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Delete(row) })
	}
	stationVoice := models.StationVoice{StationID: station.ID, VoiceID: voice.ID}
	if err := db.Create(&stationVoice).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Exec("DELETE FROM station_voice_assets WHERE station_voice_id = ?", stationVoice.ID)
		db.Delete(&stationVoice)
	})
	t.Cleanup(func() { db.Exec("DELETE FROM station_assets WHERE station_id = ?", station.ID) })
	cfg := &config.Config{Audio: config.AudioConfig{ProcessedPath: t.TempDir()}}
	dir := cfg.Audio.AssetsPath()
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	old := now.Add(-25 * time.Hour)
	// Both asset tables reference a file.
	kept := map[string]bool{"unreferenced.wav": false, "fresh.wav": true}
	for scope, owner := range map[models.AssetScope]int64{
		models.AssetScopeStation: station.ID, models.AssetScopeStationVoice: stationVoice.ID,
	} {
		file := utils.NewAssetFilename()
		if _, err := repository.NewAssetRepository(db).Save(t.Context(), scope, owner,
			&models.Asset{Slot: "sting", Kind: models.AssetSound, File: file}); err != nil {
			t.Fatal(err)
		}
		writeCleanupFile(t, filepath.Join(dir, file), old)
		kept[file] = true
	}
	writeCleanupFile(t, filepath.Join(dir, "unreferenced.wav"), old)
	writeCleanupFile(t, filepath.Join(dir, "fresh.wav"), now)

	service := NewBulletinCleanupService(db, cfg)
	if err := service.cleanAssetLeftovers(t.Context(), now); err != nil {
		t.Fatalf("cleanAssetLeftovers = %v", err)
	}
	for name, want := range kept {
		if _, err := os.Lstat(filepath.Join(dir, name)); want != (err == nil) || !want && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Lstat(%s) = %v, want kept %v", name, err, want)
		}
	}
}
