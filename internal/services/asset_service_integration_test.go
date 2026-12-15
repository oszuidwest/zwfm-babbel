//go:build integration

package services

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"gorm.io/gorm"
)

type assetFixture struct {
	db      *gorm.DB
	cfg     *config.Config
	repo    *repository.AssetRepository
	service *AssetService
	// tone is two seconds of a sine.
	tone string
}

func newAssetFixture(t *testing.T) assetFixture {
	t.Helper()
	ffmpegPath, err := exec.LookPath("ffmpeg")
	if err != nil {
		t.Skip("ffmpeg not available")
	}
	ffprobePath, err := exec.LookPath("ffprobe")
	if err != nil {
		t.Skip("ffprobe not available")
	}
	db := testutil.OpenIntegrationDB(t)
	cfg := &config.Config{Audio: config.AudioConfig{
		FFmpegPath: ffmpegPath, FFprobePath: ffprobePath, ProcessedPath: t.TempDir(),
	}}
	if err := os.Mkdir(cfg.Audio.AssetsPath(), 0o750); err != nil {
		t.Fatal(err)
	}
	repo := repository.NewAssetRepository(db)
	return assetFixture{
		db: db, cfg: cfg, repo: repo,
		service: NewAssetService(repository.NewTxManager(db), repo, audio.NewService(cfg), cfg),
		tone:    lavfiFixture(t, ffmpegPath, "sine=frequency=440:duration=2"),
	}
}

func (f assetFixture) upload(t *testing.T, scope models.AssetScope, ownerID int64, slot string, u AssetUpload) (*models.Asset, bool, error) {
	t.Helper()
	return f.service.Upload(t.Context(), scope, ownerID, slot, u, f.tone)
}

// assetFiles returns the names in the assets directory.
func (f assetFixture) assetFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.cfg.Audio.AssetsPath())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestAssetService_UploadKeepsScopesApart(t *testing.T) {
	f := newAssetFixture(t)
	station := createTestStation(t, f.db)
	stationVoice := createStationVoiceFixture(t, f.db)

	speech, created, err := f.upload(t, models.AssetScopeStation, station.ID, "opener", AssetUpload{Kind: models.AssetSpeech})
	if err != nil || !created {
		t.Fatalf("Upload(speech) = %v, %v; want created", created, err)
	}
	if speech.DurationSeconds < 1.9 || speech.DurationSeconds > 2.1 || speech.MixPoint != nil {
		t.Fatalf("speech asset = %+v, want 2 s without cues", speech)
	}
	sound, created, err := f.upload(t, models.AssetScopeStationVoice, stationVoice.ID, "opener",
		AssetUpload{Kind: models.AssetSound, MixPoint: new(1.5), LoopStart: new(0.5), LoopEnd: new(2.0), FadeSeconds: new(3.0)})
	if err != nil || !created {
		t.Fatalf("Upload(sound) = %v, %v; want created", created, err)
	}
	if sound.File == speech.File || *sound.MixPoint != 1.5 || *sound.LoopEnd != 2 || *sound.FadeSeconds != 3 {
		t.Fatalf("sound asset = %+v, want its own file and cues", sound)
	}
	if files := f.assetFiles(t); len(files) != 2 {
		t.Fatalf("asset files = %v, want 2", files)
	}
	assertUmaskMode(t, utils.AssetPath(f.cfg, sound.File))
	// No conversion leftovers in ProcessedPath.
	if entries, _ := os.ReadDir(f.cfg.Audio.ProcessedPath); len(entries) != 1 {
		t.Fatalf("processed directory has %d entries, want only the assets directory", len(entries))
	}
}

func TestAssetService_ReplaceRevalidatesCues(t *testing.T) {
	f := newAssetFixture(t)
	station := createTestStation(t, f.db)
	sound, _, err := f.upload(t, models.AssetScopeStation, station.ID, "bed", AssetUpload{Kind: models.AssetSound, MixPoint: new(1.0)})
	if err != nil {
		t.Fatal(err)
	}

	// A replacement whose cues fall outside the new audio keeps the old asset.
	_, _, err = f.upload(t, models.AssetScopeStation, station.ID, "bed", AssetUpload{Kind: models.AssetSound, MixPoint: new(2.5)})
	if v, ok := errors.AsType[*apperrors.ValidationError](err); !ok || v.Errors[0].Field != "mix_point" {
		t.Fatalf("Upload(cue past the end) = %v, want a mix_point validation error", err)
	}
	if got, err := f.repo.ResolveAsset(t.Context(), models.AssetScopeStation, station.ID, "bed"); err != nil || got.File != sound.File {
		t.Fatalf("ResolveAsset after refused replace = %+v, %v; want %s", got, err, sound.File)
	}

	replaced, created, err := f.upload(t, models.AssetScopeStation, station.ID, "bed", AssetUpload{Kind: models.AssetSound})
	if err != nil || created || replaced.File == sound.File || replaced.MixPoint != nil {
		t.Fatalf("Upload(replace) = %+v, %v, %v; want a new file without cues", replaced, created, err)
	}
	if files := f.assetFiles(t); len(files) != 1 || files[0] != replaced.File {
		t.Fatalf("asset files = %v, want only %s", files, replaced.File)
	}
}

func TestAssetService_Delete(t *testing.T) {
	f := newAssetFixture(t)
	station := createTestStation(t, f.db)
	if _, _, err := f.upload(t, models.AssetScopeStation, station.ID, "sting", AssetUpload{Kind: models.AssetSound}); err != nil {
		t.Fatal(err)
	}

	if err := f.service.Delete(t.Context(), models.AssetScopeStation, station.ID, "sting"); err != nil {
		t.Fatalf("Delete() = %v", err)
	}
	if _, err := f.repo.ResolveAsset(t.Context(), models.AssetScopeStation, station.ID, "sting"); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("ResolveAsset after delete = %v, want ErrNotFound", err)
	}
	if files := f.assetFiles(t); len(files) != 0 {
		t.Fatalf("asset files = %v, want none", files)
	}
	err := f.service.Delete(t.Context(), models.AssetScopeStation, station.ID, "sting")
	if _, ok := errors.AsType[*apperrors.NotFoundError](err); !ok {
		t.Fatalf("Delete() again = %v, want not found", err)
	}
}

func TestAssetService_UploadForMissingOwner(t *testing.T) {
	f := newAssetFixture(t)
	_, _, err := f.upload(t, models.AssetScopeStation, 1<<40, "opener", AssetUpload{Kind: models.AssetSound})
	if _, ok := errors.AsType[*apperrors.NotFoundError](err); !ok {
		t.Fatalf("Upload() = %v, want not found", err)
	}
	if files := f.assetFiles(t); len(files) != 0 {
		t.Fatalf("asset files = %v, want none", files)
	}
}

func TestOwnerDeleteRemovesAssetFiles(t *testing.T) {
	f := newAssetFixture(t)
	station := createTestStation(t, f.db)
	stationVoice := createStationVoiceFixture(t, f.db)
	if _, _, err := f.upload(t, models.AssetScopeStation, station.ID, "sting", AssetUpload{Kind: models.AssetSound}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.upload(t, models.AssetScopeStationVoice, stationVoice.ID, "intro", AssetUpload{Kind: models.AssetSpeech}); err != nil {
		t.Fatal(err)
	}

	stations := NewStationService(repository.NewTxManager(f.db), repository.NewStationRepository(f.db), f.repo, f.cfg)
	if err := stations.Delete(t.Context(), station.ID); err != nil {
		t.Fatalf("delete station: %v", err)
	}
	stationVoices := newStationVoiceTestService(f.db)
	stationVoices.config = f.cfg
	if err := stationVoices.Delete(t.Context(), stationVoice.ID); err != nil {
		t.Fatalf("delete station-voice: %v", err)
	}

	if files := f.assetFiles(t); len(files) != 0 {
		t.Fatalf("asset files = %v, want none", files)
	}
	var rows int64
	if err := f.db.Table("station_voice_assets").Where("station_voice_id = ?", stationVoice.ID).Count(&rows).Error; err != nil || rows != 0 {
		t.Fatalf("station-voice asset rows = %d, %v; want 0", rows, err)
	}
}

// assertUmaskMode fails unless path has the mode the umask gives a new file.
func assertUmaskMode(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// os.Create applies the umask the same way FFmpeg does.
	ref, err := os.Create(filepath.Join(t.TempDir(), "ref.wav"))
	if err != nil {
		t.Fatal(err)
	}
	refInfo, err := ref.Stat()
	if err := errors.Join(err, ref.Close()); err != nil {
		t.Fatal(err)
	}
	if mode, want := info.Mode().Perm(), refInfo.Mode().Perm(); mode != want {
		t.Fatalf("published file mode = %v, want %v from the umask", mode, want)
	}
}
