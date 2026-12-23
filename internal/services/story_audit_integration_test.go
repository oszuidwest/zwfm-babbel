//go:build integration

package services

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"gorm.io/gorm"
)

// openAuditIntegrationTx returns a transaction that is rolled back after the
// test, so services can write through nested savepoints without leaving data.
func openAuditIntegrationTx(t *testing.T) *gorm.DB {
	t.Helper()
	tx := testutil.OpenIntegrationDB(t).Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	t.Cleanup(func() {
		if err := tx.Rollback().Error; err != nil {
			t.Error(err)
		}
	})
	return tx
}

// interleavingRepository runs the other request before the first locks the story row.
type interleavingRepository struct {
	storyRepository
	during func()
}

func (r *interleavingRepository) SaveRecording(ctx context.Context, id int64, u repository.RecordingUpdate) (int64, error) {
	if during := r.during; during != nil {
		r.during = nil
		during()
	}
	return r.storyRepository.SaveRecording(ctx, id, u)
}

func TestStoryService_ConcurrentAudioRequestsPublishOwnFiles(t *testing.T) {
	tests := []struct {
		name    string
		source  string
		wantErr error
	}{
		{name: "other request fails", source: "anullsrc=r=48000:cl=mono:d=1", wantErr: audio.ErrSilent},
		{name: "other request succeeds", source: "sine=frequency=880:duration=2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := testutil.OpenIntegrationDB(t)
			service := newAudioIntegrationService(t, db)
			repo := &interleavingRepository{storyRepository: service.storyRepo}
			service.storyRepo = repo
			voice := createAudioIntegrationVoice(t, db, "a")
			story := createAudioIntegrationStory(t, db, nil)
			firstInput := audioFixture(t, service, "sine=frequency=440:duration=1")
			otherInput := audioFixture(t, service, tt.source)

			repo.during = func() {
				if _, err := service.ProcessAudio(t.Context(), story.ID, otherInput, voice.ID, nil); !errors.Is(err, tt.wantErr) {
					t.Fatalf("other request = %v, want %v", err, tt.wantErr)
				}
			}
			if _, err := service.ProcessAudio(t.Context(), story.ID, firstInput, voice.ID, nil); err != nil {
				t.Fatalf("first request = %v, want success", err)
			}

			finalPath := utils.RecordingPath(service.config, story.ID, voice.ID)
			duration, err := service.audioSvc.Duration(t.Context(), finalPath)
			if err != nil {
				t.Fatal(err)
			}
			if math.Abs(duration-1) > 0.1 {
				t.Fatalf("published %.3f s, want the first request's 1 s audio", duration)
			}
			// duration_seconds is DECIMAL(8,2), rounded to hundredths by MySQL.
			state := audioStateOf(t, service, db, story.ID)
			if len(state.Recordings) != 1 || state.Recordings[0].AudioFile != filepath.Base(finalPath) ||
				math.Abs(*state.Recordings[0].DurationSeconds-duration) > 0.005 || len(state.Files) != 1 {
				t.Fatalf("state = %+v, want only %q, persisted with its %.3f s", state, filepath.Base(finalPath), duration)
			}
			assertUmaskMode(t, finalPath)
		})
	}
}

// An upload in the same voice that lands while ElevenLabs generates must
// survive a non-forced request; force replaces it. An upload in another voice
// is a recording of its own.
func TestGenerateTTS_AudioUploadedDuringGeneration(t *testing.T) {
	tests := []struct {
		name         string
		otherVoice   bool
		force        bool
		wantCode     string
		wantDuration float64
		wantFiles    int
		wantEvents   int
	}{
		{name: "without force keeps the upload", wantCode: "story.audio_exists", wantDuration: 2, wantFiles: 1, wantEvents: 1},
		{name: "force replaces the upload", force: true, wantDuration: 1, wantFiles: 1, wantEvents: 2},
		{name: "upload in another voice", otherVoice: true, wantDuration: 1, wantFiles: 2, wantEvents: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := testutil.OpenIntegrationDB(t)
			service := newAudioIntegrationService(t, db)
			repo := &interleavingRepository{storyRepository: service.storyRepo}
			service.storyRepo = repo
			voice, other := createAudioIntegrationVoice(t, db, "a"), createAudioIntegrationVoice(t, db, "b")
			story := createAudioIntegrationStory(t, db, &voice.ID)
			uploaded := voice
			if tt.otherVoice {
				uploaded = other
			}
			speech, err := os.ReadFile(audioFixture(t, service, "sine=frequency=440:duration=1")) // #nosec G304 - test temp file.
			if err != nil {
				t.Fatal(err)
			}
			service.ttsSvc = &fakeSpeechGenerator{data: speech}
			service.ttsSettingsSvc = &fakeTTSSettingsGetter{settings: &models.TTSSettings{}}
			service.pronunciationInjector = NewPronunciationInjector(&fakePronunciationRuleLister{})
			upload := audioFixture(t, service, "sine=frequency=880:duration=2")
			repo.during = func() {
				if _, err := service.ProcessAudio(t.Context(), story.ID, upload, uploaded.ID, nil); err != nil {
					t.Fatal(err)
				}
			}

			_, err = service.GenerateTTS(t.Context(), story.ID, tt.force, nil, nil)

			if tt.wantCode != "" {
				assertConflict(t, err, tt.wantCode)
			} else if err != nil {
				t.Fatal(err)
			}
			finalPath := utils.RecordingPath(service.config, story.ID, voice.ID)
			duration, err := service.audioSvc.Duration(t.Context(), finalPath)
			if err != nil {
				t.Fatal(err)
			}
			state := audioStateOf(t, service, db, story.ID)
			if math.Abs(duration-tt.wantDuration) > 0.1 || len(state.Recordings) != tt.wantFiles || state.Recordings[0].VoiceID != voice.ID ||
				math.Abs(*state.Recordings[0].DurationSeconds-tt.wantDuration) > 0.1 ||
				len(state.Files) != tt.wantFiles || len(state.EventIDs) != tt.wantEvents {
				t.Fatalf("file %.3f s, state %+v, want %.0f s, %d files and %d events", duration, state, tt.wantDuration, tt.wantFiles, tt.wantEvents)
			}
		})
	}
}

func TestGenerateTTSAuditAndFailedPublication(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := newAudioIntegrationService(t, db)
	voice, given := createAudioIntegrationVoice(t, db, "a"), createAudioIntegrationVoice(t, db, "b")
	story := createAudioIntegrationStory(t, db, &voice.ID)
	speech := func(source string) []byte {
		data, err := os.ReadFile(audioFixture(t, service, source)) // #nosec G304 - test temp file.
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	speechGenerator := &fakeSpeechGenerator{data: speech("sine=frequency=440:duration=1")}
	service.ttsSvc = speechGenerator
	service.ttsSettingsSvc = &fakeTTSSettingsGetter{settings: &models.TTSSettings{}}
	service.pronunciationInjector = NewPronunciationInjector(&fakePronunciationRuleLister{})
	actor := int64(307)
	revision, err := service.GenerateTTS(t.Context(), story.ID, false, &given.ID, &actor)
	if err != nil {
		t.Fatal(err)
	}
	if stored, err := service.storyRepo.GetByID(t.Context(), story.ID); err != nil || revision != stored.Revision {
		t.Fatalf("GenerateTTS() revision = %d, want the stored one (%+v, %v)", revision, stored, err)
	}
	var events []models.AuditEvent
	if err := db.Where("entity_type = ? AND entity_id = ?", models.AuditEntityStory, story.ID).Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Action != models.AuditActionTTS || events[0].UserID == nil || *events[0].UserID != actor {
		t.Fatalf("TTS events = %+v", events)
	}
	published := audioStateOf(t, service, db, story.ID)
	if got := published.Recordings; speechGenerator.voice != "b" || len(got) != 1 || got[0].VoiceID != given.ID {
		t.Fatalf("spoken by %q, stored %+v, want b and voice %d", speechGenerator.voice, got, given.ID)
	}

	sentinel := errors.New("audit unavailable")
	testutil.RejectAuditWrites(t, db, func() error { return sentinel })
	speechGenerator.data = speech("sine=frequency=880:duration=2")
	if _, err := service.GenerateTTS(t.Context(), story.ID, true, &given.ID, &actor); !errors.Is(err, sentinel) {
		t.Fatalf("failed TTS = %v", err)
	}
	// The filename never changes, so only the contents show a premature publish.
	if after := audioStateOf(t, service, db, story.ID); !reflect.DeepEqual(after, published) {
		t.Fatalf("failed publication changed state to %+v, want %+v", after, published)
	}
}

func TestStoryAudioNotPublishedWhenAuditFails(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := newAudioIntegrationService(t, db)
	voice := createAudioIntegrationVoice(t, db, "a")
	story := createAudioIntegrationStory(t, db, nil)
	actor := int64(307)
	upload := audioFixture(t, service, "sine=frequency=440:duration=1")
	// The repeated upload changes no column but still replaces what listeners hear.
	for range 2 {
		if _, err := service.ProcessAudio(t.Context(), story.ID, upload, voice.ID, &actor); err != nil {
			t.Fatal(err)
		}
	}
	var events []models.AuditEvent
	if err := db.Where("entity_type = ? AND entity_id = ?", models.AuditEntityStory, story.ID).Order("id").Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || string(events[1].Changes) != "{}" {
		t.Fatalf("upload events = %+v", events)
	}
	for _, event := range events {
		if event.Action != models.AuditActionAudio || event.UserID == nil || *event.UserID != actor {
			t.Fatalf("upload event = %+v", event)
		}
	}
	published := audioStateOf(t, service, db, story.ID)

	sentinel := errors.New("audit unavailable")
	testutil.RejectAuditWrites(t, db, func() error { return sentinel })
	if _, err := service.ProcessAudio(t.Context(), story.ID, audioFixture(t, service, "sine=frequency=880:duration=2"), voice.ID, &actor); !errors.Is(err, sentinel) {
		t.Fatalf("ProcessAudio = %v, want audit error", err)
	}
	if after := audioStateOf(t, service, db, story.ID); !reflect.DeepEqual(after, published) {
		t.Fatalf("failed audit changed state to %+v, want %+v", after, published)
	}
}

func TestStoryAudioRenameFailureRollsBack(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := newAudioIntegrationService(t, db)
	voice := createAudioIntegrationVoice(t, db, "a")
	story := createAudioIntegrationStory(t, db, nil)
	// A directory in place of the published file makes the rename fail.
	if err := os.Mkdir(utils.RecordingPath(service.config, story.ID, voice.ID), 0o750); err != nil {
		t.Fatal(err)
	}
	before := audioStateOf(t, service, db, story.ID)

	_, err := service.ProcessAudio(t.Context(), story.ID, audioFixture(t, service, "sine=frequency=880:duration=2"), voice.ID, nil)
	_, isDatabaseErr := errors.AsType[*apperrors.DatabaseError](err)
	if audioErr, ok := errors.AsType[*apperrors.AudioError](err); !ok || audioErr.Operation != "finalize" || isDatabaseErr {
		t.Fatalf("ProcessAudio = %v, want only a finalize audio error", err)
	}
	if after := audioStateOf(t, service, db, story.ID); !reflect.DeepEqual(after, before) {
		t.Fatalf("failed rename changed state to %+v, want %+v", after, before)
	}
}

func TestStoryAudioForMissingOrDeletedStoryKeepsPublishedFile(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := newAudioIntegrationService(t, db)
	voice := createAudioIntegrationVoice(t, db, "a")
	deleted := createAudioIntegrationStory(t, db, nil)
	if _, err := service.ProcessAudio(t.Context(), deleted.ID, audioFixture(t, service, "sine=frequency=440:duration=1"), voice.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := repository.NewStoryRepository(db).SoftDelete(t.Context(), deleted.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	// A file can outlive its story row.
	missingID := int64(math.MaxInt64)
	if err := os.WriteFile(utils.RecordingPath(service.config, missingID, voice.ID), []byte("orphaned audio"), 0o600); err != nil {
		t.Fatal(err)
	}
	// An event leaked into the shared database would hide in the next run's before.
	t.Cleanup(func() {
		if err := db.Where("entity_type = ? AND entity_id = ?", models.AuditEntityStory, missingID).Delete(&models.AuditEvent{}).Error; err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	replacement := audioFixture(t, service, "sine=frequency=880:duration=2")
	for _, tt := range []struct {
		name    string
		id      int64
		wantErr func(error) bool
	}{
		{"deleted", deleted.ID, func(err error) bool { _, ok := errors.AsType[*repository.StoryDeletedError](err); return ok }},
		{"missing", missingID, func(err error) bool { _, ok := errors.AsType[*apperrors.NotFoundError](err); return ok }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := audioStateOf(t, service, db, tt.id)
			if _, err := service.ProcessAudio(t.Context(), tt.id, replacement, voice.ID, nil); !tt.wantErr(err) {
				t.Fatalf("ProcessAudio = %v", err)
			}
			if after := audioStateOf(t, service, db, tt.id); !reflect.DeepEqual(after, before) {
				t.Fatalf("rejected publication changed state to %+v, want %+v", after, before)
			}
		})
	}
}

func TestStoryAudioPublishedInsideTransaction(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := newAudioIntegrationService(t, db)
	given := createAudioIntegrationVoice(t, db, "b")
	story := createAudioIntegrationStory(t, db, nil)
	voiceID, err := service.CheckAudioUpload(t.Context(), story.ID, &given.ID)
	if err != nil {
		t.Fatal(err)
	}
	finalPath := utils.RecordingPath(service.config, story.ID, given.ID)
	probed := false
	service.storyRepo = probingStoryRepository{
		StoryRepository: repository.NewStoryRepository(db),
		probe: func() {
			probed = true
			// Other connections see neither write before the rename and commit.
			if mid := audioStateOf(t, service, db, story.ID); len(mid.Recordings) != 0 || len(mid.EventIDs) != 0 {
				t.Errorf("state visible before commit = %+v", mid)
			}
			if _, err := os.Stat(finalPath); !os.IsNotExist(err) {
				t.Errorf("audio published before the row and audit writes returned: %v", err)
			}
		},
	}
	if _, err := service.ProcessAudio(t.Context(), story.ID, audioFixture(t, service, "sine=frequency=440:duration=1"), voiceID, nil); err != nil {
		t.Fatal(err)
	}
	if !probed {
		t.Fatal("probe did not run during the publication")
	}
	if after := audioStateOf(t, service, db, story.ID); len(after.Recordings) != 1 || after.Recordings[0].VoiceID != given.ID ||
		len(after.EventIDs) != 1 || after.Files[after.Recordings[0].AudioFile] == "" {
		t.Fatalf("published state = %+v", after)
	}
}

func TestDeleteRecordingKeepsOtherVoices(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := newAudioIntegrationService(t, db)
	kept, removed := createAudioIntegrationVoice(t, db, "a"), createAudioIntegrationVoice(t, db, "b")
	story := createAudioIntegrationStory(t, db, &removed.ID)
	input := audioFixture(t, service, "sine=frequency=440:duration=1")
	for _, voice := range []models.Voice{kept, removed} {
		if _, err := service.ProcessAudio(t.Context(), story.ID, input, voice.ID, nil); err != nil {
			t.Fatal(err)
		}
	}

	if err := service.DeleteRecording(t.Context(), story.ID, removed.ID, nil); err != nil {
		t.Fatal(err)
	}
	state := audioStateOf(t, service, db, story.ID)
	if len(state.Recordings) != 1 || state.Recordings[0].VoiceID != kept.ID || len(state.Files) != 1 ||
		state.Files[state.Recordings[0].AudioFile] == "" || len(state.EventIDs) != 3 {
		t.Fatalf("state = %+v, want only the recording of voice %d and three events", state, kept.ID)
	}
	err := service.DeleteRecording(t.Context(), story.ID, removed.ID, nil)
	if _, ok := errors.AsType[*apperrors.NotFoundError](err); !ok {
		t.Fatalf("second DeleteRecording() = %v, want not found", err)
	}
}

func TestStoryAudioCommitsAfterRequestCancel(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := newAudioIntegrationService(t, db)
	voice := createAudioIntegrationVoice(t, db, "a")
	story := createAudioIntegrationStory(t, db, nil)
	finalPath := utils.RecordingPath(service.config, story.ID, voice.ID)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	service.txManager = cancelAfterPublish{TxManager: service.txManager, t: t, finalPath: finalPath, cancel: cancel}

	if _, err := service.ProcessAudio(ctx, story.ID, audioFixture(t, service, "sine=frequency=440:duration=1"), voice.ID, nil); err != nil {
		t.Fatalf("ProcessAudio = %v, want success after the request was cancelled", err)
	}
	if ctx.Err() == nil {
		t.Fatal("request was not cancelled during the publication")
	}
	if after := audioStateOf(t, service, db, story.ID); len(after.Recordings) != 1 || *after.Recordings[0].DurationSeconds <= 0 ||
		len(after.EventIDs) != 1 || after.Files[after.Recordings[0].AudioFile] == "" {
		t.Fatalf("published state = %+v, want the row, its audit event and the file", after)
	}
}

// createAudioIntegrationVoice creates a voice with an ElevenLabs ID and
// removes it on cleanup, after stories created later.
func createAudioIntegrationVoice(t *testing.T, db *gorm.DB, elevenLabsID string) models.Voice {
	t.Helper()
	voice := models.Voice{Name: t.Name() + " " + elevenLabsID, ElevenLabsVoiceID: &elevenLabsID}
	if err := db.Create(&voice).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Delete(&voice).Error; err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	return voice
}

// newAudioIntegrationService returns a story service that writes through db
// and publishes into a temporary directory.
func newAudioIntegrationService(t *testing.T, db *gorm.DB) *StoryService {
	t.Helper()
	s := newPublishAudioTestService(t)
	s.storyRepo, s.voiceRepo, s.txManager = repository.NewStoryRepository(db), repository.NewVoiceRepository(db), repository.NewTxManager(db)
	return s
}

// audioFixture renders an FFmpeg lavfi source to a WAV file.
func audioFixture(t *testing.T, s *StoryService, source string) string {
	t.Helper()
	return lavfiFixture(t, s.config.Audio.FFmpegPath, source)
}

// createAudioIntegrationStory creates a story without history and removes it
// and its history on cleanup.
func createAudioIntegrationStory(t *testing.T, db *gorm.DB, voiceID *int64) models.Story {
	t.Helper()
	story := models.Story{Title: t.Name(), Text: "Test speech", VoiceID: voiceID, StartDate: models.Date(time.Now()), EndDate: models.Date(time.Now())}
	if err := db.Create(&story).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, err := range []error{
			db.Unscoped().Delete(&models.Story{}, story.ID).Error,
			db.Where("entity_type = ? AND entity_id = ?", models.AuditEntityStory, story.ID).Delete(&models.AuditEvent{}).Error,
		} {
			if err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	return story
}

// audioState is what a rejected or failed publication must leave unchanged.
type audioState struct {
	Recordings []models.StoryRecording
	EventIDs   []int64
	Files      map[string]string // processed directory entry name to content hash
}

// audioStateOf reads committed state through db, outside any transaction.
func audioStateOf(t *testing.T, s *StoryService, db *gorm.DB, id int64) audioState {
	t.Helper()
	state := audioState{Files: map[string]string{}}
	if err := db.Order("voice_id").Find(&state.Recordings, "story_id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&models.AuditEvent{}).Where("entity_type = ? AND entity_id = ?", models.AuditEntityStory, id).
		Order("id").Pluck("id", &state.EventIDs).Error; err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(s.config.Audio.ProcessedPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			state.Files[entry.Name()] = "directory"
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.config.Audio.ProcessedPath, entry.Name())) // #nosec G304 - test temp file.
		if err != nil {
			t.Fatal(err)
		}
		state.Files[entry.Name()] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	return state
}

func TestTTSSettingsUpdateAuditFailure(t *testing.T) {
	tx := openAuditIntegrationTx(t)
	service := NewTTSSettingsService(repository.NewTTSSettingsRepository(tx), repository.NewTxManager(tx))
	before, err := service.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var auditErr error
	testutil.RejectAuditWrites(t, tx, func() error { return auditErr })
	prefix := before.TTSStylePrefix + " changed"
	update := func() error {
		_, err := service.Update(t.Context(), &UpdateTTSSettingsRequest{TTSStylePrefix: &prefix, ActorUserID: new(int64(307))})
		return err
	}

	auditErr = errors.New("audit unavailable")
	if err := update(); !errors.Is(err, auditErr) {
		t.Fatalf("update = %v", err)
	}
	after, err := service.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if after.TTSStylePrefix != before.TTSStylePrefix {
		t.Fatal("settings update survived failed audit")
	}

	// A missing audit table must not be reported as missing tts_settings.
	auditErr = &mysql.MySQLError{Number: 1146, Message: "Table 'babbel.audit_events' doesn't exist"}
	var notInitialized *apperrors.NotInitializedError
	if err := update(); !errors.As(err, &notInitialized) ||
		notInitialized.Resource != "audit_events" || notInitialized.Hint != apperrors.MissingTableHint {
		t.Fatalf("missing audit table = %#v", err)
	}
}

// afterStoryCommit runs another edit after the real commit, before control
// returns to the service that published the audio.
type afterStoryCommit struct {
	repository.TxManager
	edit func()
}

func (m afterStoryCommit) WithTransaction(ctx context.Context, fn func(context.Context) error) error {
	if err := m.TxManager.WithTransaction(ctx, fn); err != nil {
		return err
	}
	m.edit()
	return nil
}

// New audio returns the revision it made even when another edit commits
// before the service returns.
func TestStoryService_AudioReturnsItsOwnRevision(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := repository.NewStoryRepository(db)
	voice := createAudioIntegrationVoice(t, db, "a")
	story := createAudioIntegrationStory(t, db, nil)
	start := story.Revision
	service := newAudioIntegrationService(t, db)
	service.txManager = afterStoryCommit{TxManager: service.txManager, edit: func() {
		if err := repo.Update(t.Context(), story.ID, &repository.StoryUpdate{Title: new("Other edit")}); err != nil {
			t.Fatalf("concurrent edit: %v", err)
		}
	}}

	revision, err := service.ProcessAudio(t.Context(), story.ID, audioFixture(t, service, "sine=frequency=440:duration=1"), voice.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if revision != start+1 {
		t.Fatalf("returned revision = %d, want %d, the one the audio made", revision, start+1)
	}
	if stored, err := repo.GetByID(t.Context(), story.ID); err != nil || stored.Revision != start+2 {
		t.Fatalf("stored story = %+v (%v), want revision %d after the other write", stored, err, start+2)
	}
}
