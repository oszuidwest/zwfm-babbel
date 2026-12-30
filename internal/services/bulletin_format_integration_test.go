//go:build integration

package services

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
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
	db                        *gorm.DB
	cfg                       *config.Config
	ffmpeg                    string
	stationID, stationVoiceID int64
	stations                  *repository.StationRepository
	service                   *BulletinService
	alerts                    *capturingAlerter
}

// newFormatFixture creates a station without a format, one station-voice and
// stories with rendered audio for it.
func newFormatFixture(t *testing.T, stories int) *formatFixture {
	t.Helper()
	ffmpegPath, ffprobePath := requireAudioTools(t)
	db := testutil.OpenIntegrationTx(t)
	cfg := &config.Config{Audio: config.AudioConfig{
		FFmpegPath: ffmpegPath, FFprobePath: ffprobePath, ProcessedPath: t.TempDir(), OutputPath: t.TempDir(),
	}}
	stationVoice := createStationVoiceFixture(t, db)
	for i := range stories {
		story := models.Story{Title: fmt.Sprintf("%s %d", t.Name(), i), Text: "Test", VoiceID: &stationVoice.VoiceID,
			Status: models.StoryStatusActive, Weekdays: 127,
			Recordings: []models.StoryRecording{{VoiceID: stationVoice.VoiceID, AudioFile: fmt.Sprintf("stored_%d.wav", i)}},
			StartDate:  models.Date(time.Now().AddDate(0, 0, -1)), EndDate: models.Date(time.Now().AddDate(0, 0, 1))}
		if err := db.Create(&story).Error; err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(cfg.Audio.ProcessedPath, story.Recordings[0].AudioFile)
		if err := os.WriteFile(path, testutil.WAV(1, 48000, 48000), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stations := repository.NewStationRepository(db)
	alerts := &capturingAlerter{}
	return &formatFixture{db: db, cfg: cfg, ffmpeg: ffmpegPath, stationID: stationVoice.StationID, stationVoiceID: stationVoice.ID, stations: stations,
		alerts: alerts, service: NewBulletinService(BulletinServiceDeps{
			TxManager: repository.NewTxManager(db), BulletinRepo: repository.NewBulletinRepository(db), StationRepo: stations,
			StoryRepo: repository.NewStoryRepository(db), AssetRepo: repository.NewAssetRepository(db), AudioSvc: audio.NewService(cfg),
			Config: cfg, Alerts: alerts,
		})}
}

// setStoryBlocks stores a format of n story blocks.
func (f *formatFixture) setStoryBlocks(t *testing.T, n int) {
	t.Helper()
	format := &models.Format{Version: 1}
	for i := range n {
		format.Elements = append(format.Elements, models.FormatElement{ID: fmt.Sprintf("s%d", i+1), Type: models.ElementStory})
	}
	if err := f.stations.SetFormat(t.Context(), f.stationID, format); err != nil {
		t.Fatal(err)
	}
}

// addBreakingVoice links a second voice to the station and gives it a breaking
// story that only that voice recorded.
func (f *formatFixture) addBreakingVoice(t *testing.T) (models.StationVoice, models.Story) {
	t.Helper()
	voice := createNamedVoice(t, f.db, t.Name()+"/added")
	link := models.StationVoice{StationID: f.stationID, VoiceID: voice.ID}
	if err := f.db.Create(&link).Error; err != nil {
		t.Fatal(err)
	}
	story := models.Story{Title: t.Name(), VoiceID: &voice.ID, Status: models.StoryStatusActive, Weekdays: 127, IsBreaking: true,
		StartDate: models.Date(time.Now()), EndDate: models.Date(time.Now()),
		Recordings: []models.StoryRecording{{VoiceID: voice.ID, AudioFile: "stored_0.wav"}}}
	if err := f.db.Create(&story).Error; err != nil {
		t.Fatal(err)
	}
	return link, story
}

func (f *formatFixture) bulletinCount(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := f.db.Model(&models.Bulletin{}).Where("station_id = ?", f.stationID).Count(&n).Error; err != nil {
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
// refusal stores nothing and raises its own alert, a stored bulletin
// resolves both alerts.
func TestBulletinService_FormatAndShortage(t *testing.T) {
	f := newFormatFixture(t, 2)
	id := f.stationID
	formatKey, shortageKey := fmt.Sprintf("bulletin_format:%d", id), fmt.Sprintf("bulletin_shortage:%d", id)

	_, err := f.service.Create(t.Context(), id)
	if conflict, ok := errors.AsType[*apperrors.ConflictError](err); !ok || conflict.Code != apperrors.CodeBulletinNoFormat {
		t.Fatalf("Create() without a format error = %v, want bulletin.no_format", err)
	}
	if !slices.Equal(f.alertKeys(), []string{formatKey}) {
		t.Fatalf("alerts = %v, want %s", f.alertKeys(), formatKey)
	}

	f.setStoryBlocks(t, 3)
	_, err = f.service.Create(t.Context(), id)
	assertShortage(t, err, apperrors.CodeBulletinInsufficientStories, "2 playable stories for 3 story blocks")
	if keys := f.alertKeys(); keys[len(keys)-1] != shortageKey || !strings.HasPrefix(f.alerts.events[len(keys)-1].Details, "2 playable stories for 3 story blocks") {
		t.Fatalf("alerts = %+v, want the shortage alert with its counts", f.alerts.events)
	}
	if n := f.bulletinCount(t); n != 0 {
		t.Fatalf("bulletins = %d after refusals, want 0", n)
	}

	f.setStoryBlocks(t, 2)
	created, err := f.service.Create(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if created.StoryCount != 2 {
		t.Fatalf("bulletin = %+v, want 2 stories", created)
	}
	if !slices.Contains(f.alerts.resolved, formatKey) || !slices.Contains(f.alerts.resolved, shortageKey) {
		t.Fatalf("resolved = %v, want %s and %s", f.alerts.resolved, formatKey, shortageKey)
	}
}

// A selected story whose file is missing gets no replacement.
func TestBulletinService_MissingFileIsAShortage(t *testing.T) {
	f := newFormatFixture(t, 3)
	f.setStoryBlocks(t, 2)
	if err := f.db.Model(&models.Story{}).Where("title = ?", t.Name()+" 0").Update("is_breaking", true).Error; err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.cfg.Audio.ProcessedPath, "stored_0.wav")); err != nil {
		t.Fatal(err)
	}
	_, err := f.service.Create(t.Context(), f.stationID)
	assertShortage(t, err, apperrors.CodeBulletinInsufficientStories, "1 playable stories for 2 story blocks")
}

// A bulletin without a breaking story that only another voice recorded raises
// the breaking alert, until that voice reads. Only a stored bulletin counts.
func TestBulletinService_AlertsBreakingStoryLeftOut(t *testing.T) {
	f := newFormatFixture(t, 2)
	f.setStoryBlocks(t, 2)
	key := fmt.Sprintf("bulletin_breaking:%d", f.stationID)
	_, breaking := f.addBreakingVoice(t)

	if _, err := f.service.Create(t.Context(), f.stationID); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.alertKeys(), []string{key}) || !strings.Contains(f.alerts.events[0].Details, fmt.Sprintf("[%q]", breaking.Title)) {
		t.Fatalf("alerts = %+v, want %s for story %q", f.alerts.events, key, breaking.Title)
	}

	// Both voices can fill one block, so the one with the breaking story reads.
	f.setStoryBlocks(t, 1)
	notStored := errors.New("not stored")
	_, err := f.service.build(t.Context(), f.stationID, func(context.Context, int64) error { return notStored })
	if !errors.Is(err, notStored) || len(f.alerts.events) != 1 || slices.Contains(f.alerts.resolved, key) {
		t.Fatalf("build() = %v, alerts = %+v, resolved = %v; want no change without a stored bulletin", err, f.alerts.events, f.alerts.resolved)
	}
	if _, err := f.service.Create(t.Context(), f.stationID); err != nil {
		t.Fatal(err)
	}
	if len(f.alerts.events) != 1 || !slices.Contains(f.alerts.resolved, key) {
		t.Fatalf("alerts = %+v, resolved = %v; want %s resolved", f.alerts.events, f.alerts.resolved, key)
	}
}

func TestBulletinService_ZeroPlayableStories(t *testing.T) {
	f := newFormatFixture(t, 0)
	f.setStoryBlocks(t, 3)
	_, err := f.service.Create(t.Context(), f.stationID)
	assertShortage(t, err, apperrors.CodeBulletinNoStories, "0 playable stories for 3 story blocks")
	if keys := f.alertKeys(); !slices.Equal(keys, []string{fmt.Sprintf("bulletin_shortage:%d", f.stationID)}) {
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
	queued, err := jobs.Enqueue(t.Context(), f.stationID)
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
	if _, err := repository.NewAssetRepository(f.db).Save(t.Context(), scope, owner, &asset); err != nil {
		t.Fatal(err)
	}
}

// A format plays the station's opener, the station-voice's intro over the
// opener's end and its bed under the speech, and closes with the opener
// again; a missing optional outro is skipped, a missing required asset is
// bulletin.missing_asset with the bulletin alert.
func TestBulletinService_RendersFormatWithAssets(t *testing.T) {
	f := newFormatFixture(t, 2)
	id := f.stationID
	f.saveAsset(t, models.AssetScopeStation, id, models.Asset{Slot: "opener", Kind: models.AssetSound},
		"sine=frequency=600:duration=2")
	f.saveAsset(t, models.AssetScopeStationVoice, f.stationVoiceID, models.Asset{Slot: "intro", Kind: models.AssetSpeech},
		"sine=frequency=3000:duration=1")
	f.saveAsset(t, models.AssetScopeStationVoice, f.stationVoiceID,
		models.Asset{Slot: "jingle", Kind: models.AssetSound, MixPoint: new(1.0)}, "sine=frequency=200:duration=4")
	format := &models.Format{Version: 1, Elements: []models.FormatElement{
		{ID: "opener", Type: models.ElementSound, Scope: models.AssetScopeStation, Slot: "opener"},
		{ID: "intro", Type: models.ElementVoice, Scope: models.AssetScopeStationVoice, Slot: "intro", Offset: -0.5},
		{ID: "s1", Type: models.ElementStory, Offset: 0.5},
		{ID: "s2", Type: models.ElementStory, Offset: 0.5},
		{ID: "outro", Type: models.ElementVoice, Scope: models.AssetScopeStationVoice, Slot: "outro", Required: new(false), Offset: 0.5},
		{ID: "closer", Type: models.ElementSound, Scope: models.AssetScopeStation, Slot: "opener"},
	}, Bed: &models.FormatBed{Scope: models.AssetScopeStationVoice, Slot: "jingle", First: "intro", Last: "outro",
		LeadIn: models.LeadIn{Cue: "mix_point"}, End: models.BedEndFade, FadeSeconds: new(1.0)}}
	if err := f.stations.SetFormat(t.Context(), id, format); err != nil {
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

// A voice linked after staff set the format has no jingle yet, or one without
// the mix point that the bed needs. It does not read, although only it
// recorded the breaking story.
func TestBulletinService_VoiceThatCannotPlayTheFormatDoesNotRead(t *testing.T) {
	f := newFormatFixture(t, 1)
	jingle := models.Asset{Slot: "jingle", Kind: models.AssetSound, MixPoint: new(0.5)}
	f.saveAsset(t, models.AssetScopeStationVoice, f.stationVoiceID, jingle, "sine=frequency=200:duration=3")
	if err := f.stations.SetFormat(t.Context(), f.stationID, &models.Format{Version: 1,
		Elements: []models.FormatElement{{ID: "s1", Type: models.ElementStory}},
		Bed: &models.FormatBed{Scope: models.AssetScopeStationVoice, Slot: "jingle", First: "s1", Last: "s1",
			LeadIn: models.LeadIn{Cue: "mix_point"}, End: models.BedEndCut},
	}); err != nil {
		t.Fatal(err)
	}
	added, _ := f.addBreakingVoice(t)

	if _, err := f.service.Create(t.Context(), f.stationID); err != nil {
		t.Fatalf("Create() = %v, want a bulletin by the voice with a jingle", err)
	}
	jingle.MixPoint = nil
	f.saveAsset(t, models.AssetScopeStationVoice, added.ID, jingle, "sine=frequency=200:duration=3")
	if _, err := f.service.Create(t.Context(), f.stationID); err != nil {
		t.Fatalf("Create() = %v, want a bulletin by the voice with a mix point", err)
	}
}

// assertConfigConflict checks the conflict and that the bulletin alert,
// raised last, carries its detail.
func (f *formatFixture) assertConfigConflict(t *testing.T, err error, code, detail string) {
	t.Helper()
	if conflict, ok := errors.AsType[*apperrors.ConflictError](err); !ok || conflict.Code != code || conflict.Message != detail {
		t.Fatalf("Create() error = %v, want %s %q", err, code, detail)
	}
	last := f.alerts.events[len(f.alerts.events)-1]
	if last.Key != fmt.Sprintf("bulletin:station:%d", f.stationID) || last.Details != detail {
		t.Fatalf("last alert = %+v, want the bulletin alert with %q", last, detail)
	}
}

// A format that does not fit its audio, such as a backtime bed whose head and
// ending outlast its window, is bulletin.invalid_timing with the bulletin
// alert.
func TestBulletinService_ImpossibleTiming(t *testing.T) {
	f := newFormatFixture(t, 1)
	id := f.stationID
	f.saveAsset(t, models.AssetScopeStation, id,
		models.Asset{Slot: "bed", Kind: models.AssetSound, DurationSeconds: 10, LoopStart: new(4.0), LoopEnd: new(8.0)}, "sine=frequency=200:duration=10")
	format := &models.Format{Version: 1, Elements: []models.FormatElement{{ID: "s1", Type: models.ElementStory}},
		Bed: &models.FormatBed{Scope: models.AssetScopeStation, Slot: "bed", First: "s1", Last: "s1",
			LeadIn: models.LeadIn{Seconds: new(0.0)}, End: models.BedEndBacktime}}
	if err := f.stations.SetFormat(t.Context(), id, format); err != nil {
		t.Fatal(err)
	}
	_, err := f.service.Create(t.Context(), id)
	f.assertConfigConflict(t, err, apperrors.CodeBulletinInvalidTiming, fmt.Sprintf(
		"The format of station %d does not fit its audio: the bed cannot backtime: the 1.000 s window cannot hold the 4.000 s head and the 2.000 s ending", id))
	if want := []string{fmt.Sprintf("bulletin_shortage:%d", id)}; !slices.Equal(f.alerts.resolved, want) {
		t.Errorf("resolved alerts = %v, want %v after filling the story block", f.alerts.resolved, want)
	}
}

// A jingle without a recorded ending after its loop cannot backtime, so a voice
// whose jingle has one reads instead.
func TestBulletinService_BacktimeNeedsRecordedEnding(t *testing.T) {
	f := newFormatFixture(t, 1)
	added, _ := f.addBreakingVoice(t)
	format := &models.Format{Version: 1, Elements: []models.FormatElement{{ID: "s1", Type: models.ElementStory}},
		Bed: &models.FormatBed{Scope: models.AssetScopeStationVoice, Slot: "jingle", Required: new(false), First: "s1", Last: "s1",
			LeadIn: models.LeadIn{Cue: "mix_point"}, Loop: true, End: models.BedEndBacktime}}
	if err := f.stations.SetFormat(t.Context(), f.stationID, format); err != nil {
		t.Fatal(err)
	}
	jingle := models.Asset{Slot: "jingle", Kind: models.AssetSound, DurationSeconds: 3,
		MixPoint: new(0.5), LoopStart: new(0.5), LoopEnd: new(2.5)}
	f.saveAsset(t, models.AssetScopeStationVoice, f.stationVoiceID, jingle, "sine=frequency=200:duration=3")
	// No loop, and a loop to the end of the file.
	for _, loop := range [][2]*float64{{nil, nil}, {new(0.5), new(3.0)}} {
		jingle.LoopStart, jingle.LoopEnd = loop[0], loop[1]
		f.saveAsset(t, models.AssetScopeStationVoice, added.ID, jingle, "sine=frequency=200:duration=3")
		bulletin, err := f.service.Create(t.Context(), f.stationID)
		if err != nil || bulletin.VoiceID == nil || *bulletin.VoiceID == added.VoiceID {
			t.Errorf("Create() = %+v, %v, want a bulletin by the voice with a recorded ending", bulletin, err)
		}
	}
}
