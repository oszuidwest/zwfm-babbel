//go:build integration

package services

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"gorm.io/gorm"
)

type formatFixture struct {
	db           *gorm.DB
	cfg          *config.Config
	ffmpeg       string
	station      models.Station
	stationVoice models.StationVoice
	stations     *repository.StationRepository
	service      *BulletinService
	alerts       *capturingAlerter
}

// newFormatFixture creates a station without a format, one station-voice and
// stories with rendered audio for it.
func newFormatFixture(t *testing.T, stories int) *formatFixture {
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
		FFmpegPath: ffmpegPath, FFprobePath: ffprobePath, ProcessedPath: t.TempDir(), OutputPath: t.TempDir(),
	}}
	station := createTestStation(t, db)
	voice := createNamedVoice(t, db, t.Name())
	stationVoice := models.StationVoice{StationID: station.ID, VoiceID: voice.ID}
	if err := db.Create(&stationVoice).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Unscoped().Where("voice_id = ?", voice.ID).Delete(&models.Story{}).Error; err != nil {
			t.Errorf("delete stories: %v", err)
		}
	})
	for i := range stories {
		story := models.Story{Title: fmt.Sprintf("%s %d", t.Name(), i), Text: "Test", VoiceID: &voice.ID,
			AudioFile: "story.wav", Status: models.StoryStatusActive, Weekdays: 127,
			StartDate: models.Date(time.Now().AddDate(0, 0, -1)), EndDate: models.Date(time.Now().AddDate(0, 0, 1))}
		if err := db.Create(&story).Error; err != nil {
			t.Fatal(err)
		}
		//nolint:gosec // Test fixture audio from the ffmpeg on PATH.
		out, err := exec.CommandContext(t.Context(), ffmpegPath, "-v", "error", "-f", "lavfi", "-i", "sine=frequency=1000:duration=1",
			"-ar", "48000", "-ac", "1", "-y", utils.StoryPath(cfg, story.ID)).CombinedOutput()
		if err != nil {
			t.Fatalf("render story audio: %v: %s", err, out)
		}
	}
	t.Cleanup(func() {
		if err := db.Where("station_id = ?", station.ID).Delete(&models.Bulletin{}).Error; err != nil {
			t.Errorf("delete bulletins: %v", err)
		}
	})

	stations := repository.NewStationRepository(db)
	alerts := &capturingAlerter{}
	return &formatFixture{db: db, cfg: cfg, ffmpeg: ffmpegPath, station: station, stationVoice: stationVoice, stations: stations,
		alerts: alerts, service: NewBulletinService(BulletinServiceDeps{
			TxManager: repository.NewTxManager(db), BulletinRepo: repository.NewBulletinRepository(db), StationRepo: stations,
			StoryRepo: repository.NewStoryRepository(db), AssetRepo: repository.NewAssetRepository(db), AudioSvc: audio.NewService(cfg),
			Config: cfg, Alerts: alerts,
		})}
}

// setStoryBlocks stores a format of n story blocks and returns its revision.
func (f *formatFixture) setStoryBlocks(t *testing.T, n int) int {
	t.Helper()
	format := &models.Format{Version: 1}
	for i := range n {
		format.Elements = append(format.Elements, models.FormatElement{ID: fmt.Sprintf("s%d", i+1), Type: models.ElementStory})
	}
	revision, err := f.stations.SetFormat(t.Context(), f.station.ID, format)
	if err != nil {
		t.Fatal(err)
	}
	return revision
}

func (f *formatFixture) bulletinCount(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := f.db.Model(&models.Bulletin{}).Where("station_id = ?", f.station.ID).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func assertShortage(t *testing.T, err error, code, detail string) {
	t.Helper()
	shortage, ok := errors.AsType[*apperrors.ConflictError](err)
	if !ok || shortage.Code != code || shortage.Message != detail {
		t.Fatalf("error = %v, want %s %q", err, code, detail)
	}
}

func (f *formatFixture) alertKeys() []string {
	var keys []string
	for _, e := range f.alerts.events {
		keys = append(keys, e.Key)
	}
	return keys
}

// Generation needs a format and one playable story per story block; a
// refusal stores nothing and raises its own alert, a stored bulletin keeps
// the format revision and resolves both alerts.
func TestBulletinService_FormatAndShortage(t *testing.T) {
	f := newFormatFixture(t, 2)
	id := f.station.ID
	formatKey, shortageKey := fmt.Sprintf("bulletin_format:%d", id), fmt.Sprintf("bulletin_shortage:%d", id)

	_, err := f.service.Create(t.Context(), id)
	if conflict, ok := errors.AsType[*apperrors.ConflictError](err); !ok || conflict.Code != apperrors.CodeBulletinNoFormat {
		t.Fatalf("Create() without a format error = %v, want bulletin.no_format", err)
	}
	if !slices.Equal(f.alertKeys(), []string{formatKey}) {
		t.Fatalf("alerts = %v, want %s", f.alertKeys(), formatKey)
	}

	if revision := f.setStoryBlocks(t, 3); revision != 1 {
		t.Fatalf("first revision = %d, want 1", revision)
	}
	_, err = f.service.Create(t.Context(), id)
	assertShortage(t, err, apperrors.CodeBulletinInsufficientStories, "2 playable stories for 3 story blocks")
	if keys := f.alertKeys(); keys[len(keys)-1] != shortageKey || !strings.HasPrefix(f.alerts.events[len(keys)-1].Details, "2 playable stories for 3 story blocks") {
		t.Fatalf("alerts = %+v, want the shortage alert with its counts", f.alerts.events)
	}
	if n := f.bulletinCount(t); n != 0 {
		t.Fatalf("bulletins = %d after refusals, want 0", n)
	}

	revision := f.setStoryBlocks(t, 2)
	created, err := f.service.Create(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if created.FormatRevision == nil || *created.FormatRevision != revision || created.StoryCount != 2 {
		t.Fatalf("bulletin = %+v, want format revision %d and 2 stories", created, revision)
	}
	if !slices.Contains(f.alerts.resolved, formatKey) || !slices.Contains(f.alerts.resolved, shortageKey) {
		t.Fatalf("resolved = %v, want %s and %s", f.alerts.resolved, formatKey, shortageKey)
	}
}

func TestBulletinService_ZeroPlayableStories(t *testing.T) {
	f := newFormatFixture(t, 0)
	f.setStoryBlocks(t, 3)
	_, err := f.service.Create(t.Context(), f.station.ID)
	assertShortage(t, err, apperrors.CodeBulletinNoStories, "0 playable stories for 3 story blocks")
	if keys := f.alertKeys(); !slices.Equal(keys, []string{fmt.Sprintf("bulletin_shortage:%d", f.station.ID)}) {
		t.Fatalf("alerts = %v, want only the shortage alert", keys)
	}
}

// A shortage ends the job as failed with the problem's code and detail.
// Claiming from the global queue needs a reset database, as
// `make test-integration` provides.
func TestBulletinJobService_ShortageFailsTheJob(t *testing.T) {
	f := newFormatFixture(t, 2)
	f.setStoryBlocks(t, 3)
	repo := repository.NewBulletinJobRepository(f.db)
	jobs := NewBulletinJobService(repo, f.service, config.BulletinJobConfig{GenerationTimeout: time.Minute})
	queued, err := jobs.Enqueue(t.Context(), f.station.ID)
	if err != nil {
		t.Fatal(err)
	}
	job, err := repo.ClaimNext(t.Context(), bulletinJobMaxAttempts)
	if err != nil || job == nil || job.ID != queued.ID {
		t.Fatalf("ClaimNext() = %#v, %v; want job %d", job, err, queued.ID)
	}
	if err := jobs.processJob(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	stored, err := jobs.GetByID(t.Context(), job.ID)
	if err != nil || stored.Status != models.BulletinJobFailed || stored.ErrorCode != apperrors.CodeBulletinInsufficientStories ||
		stored.ErrorDetail != "2 playable stories for 3 story blocks" {
		t.Fatalf("stored job = %#v, %v; want failed with insufficient_stories and its counts", stored, err)
	}
}

// saveAsset renders source into a new asset file and stores it in slot of
// owner in scope.
func (f *formatFixture) saveAsset(t *testing.T, scope models.AssetScope, owner int64, asset models.Asset, source string) {
	t.Helper()
	asset.File = utils.NewAssetFilename()
	channels := "2"
	if asset.Kind == models.AssetSpeech {
		channels = "1"
	}
	if err := os.MkdirAll(f.cfg.Audio.AssetsPath(), 0o750); err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // Test fixture audio from the ffmpeg on PATH.
	out, err := exec.CommandContext(t.Context(), f.ffmpeg, "-v", "error", "-f", "lavfi", "-i", source,
		"-ar", "48000", "-ac", channels, "-y", utils.AssetPath(f.cfg, asset.File)).CombinedOutput()
	if err != nil {
		t.Fatalf("render asset audio: %v: %s", err, out)
	}
	if err := repository.NewAssetRepository(f.db).Save(t.Context(), scope, owner, 0, &asset); err != nil {
		t.Fatal(err)
	}
}

// A format plays the station's opener, the station-voice's intro over the
// opener's end and its bed under the speech, and closes with the opener
// again; a missing optional outro is skipped, a missing required asset is
// bulletin.missing_asset with the bulletin alert.
func TestBulletinService_RendersFormatWithAssets(t *testing.T) {
	f := newFormatFixture(t, 2)
	id := f.station.ID
	f.saveAsset(t, models.AssetScopeStation, id, models.Asset{Slot: "opener", Kind: models.AssetSound},
		"sine=frequency=600:duration=2")
	f.saveAsset(t, models.AssetScopeStationVoice, f.stationVoice.ID, models.Asset{Slot: "intro", Kind: models.AssetSpeech},
		"sine=frequency=3000:duration=1")
	f.saveAsset(t, models.AssetScopeStationVoice, f.stationVoice.ID,
		models.Asset{Slot: "jingle", Kind: models.AssetSound, MixPoint: new(1.0)}, "sine=frequency=200:duration=4")
	format := &models.Format{Version: 1, Elements: []models.FormatElement{
		{ID: "opener", Type: models.ElementSound, Scope: models.AssetScopeStation, Slot: "opener"},
		{ID: "intro", Type: models.ElementVoice, Scope: models.AssetScopeStationVoice, Slot: "intro", Offset: new(-0.5)},
		{ID: "s1", Type: models.ElementStory},
		{ID: "s2", Type: models.ElementStory},
		{ID: "outro", Type: models.ElementVoice, Scope: models.AssetScopeStationVoice, Slot: "outro", Required: new(false)},
		{ID: "closer", Type: models.ElementSound, Scope: models.AssetScopeStation, Slot: "opener"},
	}, Bed: &models.FormatBed{Scope: models.AssetScopeStationVoice, Slot: "jingle", First: "intro", Last: "outro",
		LeadIn: models.LeadIn{Cue: "mix_point"}, End: models.BedEndFade, FadeSeconds: new(1.0)}}
	if _, err := f.stations.SetFormat(t.Context(), id, format); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.Station{}).Where("id = ?", id).Update("pause_seconds", 0.5).Error; err != nil {
		t.Fatal(err)
	}

	created, err := f.service.Create(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	// The opener ends at 2 s, the intro plays from 1.5 s, the stories of 1 s
	// follow 0.5 s apart and the opener closes; the one-shot bed ends before
	// the speech.
	if want := 7.5; math.Abs(created.DurationSeconds-want) > 0.01 {
		t.Fatalf("duration = %.3f s, want %.3f s", created.DurationSeconds, want)
	}

	if err := repository.NewAssetRepository(f.db).Delete(t.Context(), models.AssetScopeStation, id, "opener"); err != nil {
		t.Fatal(err)
	}
	_, err = f.service.Create(t.Context(), id)
	f.assertConfigConflict(t, err, apperrors.CodeBulletinMissingAsset,
		fmt.Sprintf("Required sound asset \"opener\" of station %d is missing", id))
}

// assertConfigConflict checks the conflict and that the bulletin alert,
// raised last, carries its detail.
func (f *formatFixture) assertConfigConflict(t *testing.T, err error, code, detail string) {
	t.Helper()
	if conflict, ok := errors.AsType[*apperrors.ConflictError](err); !ok || conflict.Code != code || conflict.Message != detail {
		t.Fatalf("Create() error = %v, want %s %q", err, code, detail)
	}
	last := f.alerts.events[len(f.alerts.events)-1]
	if last.Key != fmt.Sprintf("bulletin:station:%d", f.station.ID) || last.Details != detail {
		t.Fatalf("last alert = %+v, want the bulletin alert with %q", last, detail)
	}
}

// A backtime bed whose head and ending outlast its window is
// bulletin.invalid_backtime with the bulletin alert.
func TestBulletinService_ImpossibleBacktime(t *testing.T) {
	f := newFormatFixture(t, 1)
	id := f.station.ID
	f.saveAsset(t, models.AssetScopeStation, id,
		models.Asset{Slot: "bed", Kind: models.AssetSound, LoopStart: new(4.0), LoopEnd: new(8.0)}, "sine=frequency=200:duration=10")
	format := &models.Format{Version: 1, Elements: []models.FormatElement{{ID: "s1", Type: models.ElementStory}},
		Bed: &models.FormatBed{Scope: models.AssetScopeStation, Slot: "bed", First: "s1", Last: "s1",
			LeadIn: models.LeadIn{Seconds: new(0.0)}, End: models.BedEndBacktime}}
	if _, err := f.stations.SetFormat(t.Context(), id, format); err != nil {
		t.Fatal(err)
	}
	_, err := f.service.Create(t.Context(), id)
	f.assertConfigConflict(t, err, apperrors.CodeBulletinInvalidBacktime, fmt.Sprintf(
		"The bed of station %d cannot backtime: the 1.000 s window cannot hold the 4.000 s head and the 2.000 s ending", id))
}
