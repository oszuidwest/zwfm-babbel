//go:build integration

package services

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"gorm.io/gorm"
)

// probingStoryRepository probes between the restore and update, and between
// the audio update and its publication.
type probingStoryRepository struct {
	*repository.StoryRepository
	probe func()
}

func (r probingStoryRepository) Restore(ctx context.Context, id int64, actorUserID, deleteEventID *int64, ifMatch []int64) error {
	err := r.StoryRepository.Restore(ctx, id, actorUserID, deleteEventID, ifMatch)
	r.probe()
	return err
}

func (r probingStoryRepository) UpdateAudio(ctx context.Context, id int64, u repository.StoryAudioUpdate) error {
	err := r.StoryRepository.UpdateAudio(ctx, id, u)
	r.probe()
	return err
}

func TestStoryService_RestoreAppliesUpdateAtomically(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	station, story := createSelectableDeletedStory(t, db)
	today := time.Now()
	later := today.AddDate(0, 0, 10)
	start := later.Format(time.DateOnly)

	// Bulletin selection runs outside the restore's transaction, on another connection.
	var midRestore []repository.BulletinStoryData
	probed := false
	reader := repository.NewStoryRepository(db)
	service := &StoryService{
		storyRepo: probingStoryRepository{
			StoryRepository: reader,
			probe: func() {
				probed = true
				var err error
				midRestore, err = reader.GetStoriesForBulletin(context.Background(), station.ID, today, 5)
				if err != nil {
					t.Errorf("GetStoriesForBulletin() during restore: %v", err)
				}
			},
		},
		voiceRepo: repository.NewVoiceRepository(db),
		txManager: repository.NewTxManager(db),
	}

	actor := int64(307)
	restored, err := service.Restore(t.Context(), story.ID, &UpdateStoryRequest{ActorUserID: &actor, StartDate: &start, EndDate: &start}, nil)
	if err != nil {
		t.Fatalf("Restore() error = %v", err)
	}
	if restored.DeletedAt.Valid || time.Time(restored.StartDate).Format(time.DateOnly) != start {
		t.Fatalf("Restore() returned stale state: %+v", restored)
	}
	assertStoryRestoreAudit(t, db, story.ID, actor)
	if !probed {
		t.Fatal("probe did not run during the restore")
	}
	if containsStory(midRestore, story.ID) {
		t.Fatal("bulletin selection saw the restored story with its old window before the update committed")
	}
	selected, err := reader.GetStoriesForBulletin(t.Context(), station.ID, later, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !containsStory(selected, story.ID) {
		t.Fatal("restored story not selectable on its new start date")
	}
}

func assertStoryRestoreAudit(t *testing.T, db *gorm.DB, storyID, actor int64) {
	t.Helper()
	var events []models.AuditEvent
	if err := db.Where("entity_type = ? AND entity_id = ? AND action IN ?", models.AuditEntityStory, storyID,
		[]models.AuditAction{models.AuditActionRestore, models.AuditActionUpdate}).Order("id").Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Action != models.AuditActionRestore || events[1].Action != models.AuditActionUpdate {
		t.Fatalf("restore audit events = %+v", events)
	}
	for _, event := range events {
		if event.UserID == nil || *event.UserID != actor {
			t.Fatalf("restore audit actor = %v, want %d", event.UserID, actor)
		}
	}
}

func TestStoryService_RestoreRollsBackWhenUpdateFails(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	_, story := createSelectableDeletedStory(t, db)
	service := &StoryService{
		storyRepo: repository.NewStoryRepository(db),
		voiceRepo: repository.NewVoiceRepository(db),
		txManager: repository.NewTxManager(db),
	}

	// The end date lies before the start date, so the update fails after the restore ran.
	start, end := "2030-01-02", "2030-01-01"
	_, err := service.Restore(t.Context(), story.ID, &UpdateStoryRequest{StartDate: &start, EndDate: &end}, nil)
	if invalid, ok := errors.AsType[*apperrors.ValidationError](err); !ok || invalid.Errors[0].Code != apperrors.CodeDateOrder {
		t.Fatalf("Restore() error = %v, want date_order validation error", err)
	}

	var saved models.Story
	if err := db.Unscoped().First(&saved, story.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !saved.DeletedAt.Valid {
		t.Fatal("a failed update left the story restored")
	}
	var restoreEvents int64
	if err := db.Model(&models.AuditEvent{}).
		Where("entity_type = ? AND entity_id = ? AND action = ?", models.AuditEntityStory, story.ID, models.AuditActionRestore).
		Count(&restoreEvents).Error; err != nil {
		t.Fatal(err)
	}
	if restoreEvents != 0 {
		t.Fatal("a failed update left a restore audit event")
	}
}

// createSelectableDeletedStory creates a deleted story eligible for today's bulletin.
func createSelectableDeletedStory(t *testing.T, db *gorm.DB) (models.Station, models.Story) {
	t.Helper()
	station := createTestStation(t, db)
	voice := models.Voice{Name: t.Name()}
	if err := db.Create(&voice).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.StationVoice{StationID: station.ID, VoiceID: voice.ID}).Error; err != nil {
		t.Fatal(err)
	}

	repo := repository.NewStoryRepository(db)
	today := time.Now()
	story, err := repo.Create(t.Context(), &repository.StoryCreateData{
		Title: t.Name(), Text: "News", VoiceID: &voice.ID, Status: string(models.StoryStatusActive),
		StartDate: today.AddDate(0, 0, -1), EndDate: today.AddDate(0, 0, 1), Weekdays: models.WeekdaysAll,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, err := range []error{
			db.Unscoped().Where("voice_id = ?", voice.ID).Delete(&models.Story{}).Error,
			db.Where("entity_type = ? AND entity_id = ?", models.AuditEntityStory, story.ID).Delete(&models.AuditEvent{}).Error,
			db.Where("voice_id = ?", voice.ID).Delete(&models.StationVoice{}).Error,
			db.Delete(&voice).Error,
		} {
			if err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	if err := repo.UpdateAudio(t.Context(), story.ID, repository.StoryAudioUpdate{
		Action: models.AuditActionAudio, AudioFile: "restore.wav", DurationSeconds: 10,
	}); err != nil {
		t.Fatal(err)
	}
	if selected, err := repo.GetStoriesForBulletin(t.Context(), station.ID, today, 5); err != nil || !containsStory(selected, story.ID) {
		t.Fatalf("precondition: live story not selectable today (err %v)", err)
	}
	if err := repo.SoftDelete(t.Context(), story.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	return station, *story
}

func containsStory(stories []repository.BulletinStoryData, id int64) bool {
	return slices.ContainsFunc(stories, func(s repository.BulletinStoryData) bool { return s.ID == id })
}

func TestStoryService_UpdateLocksVoiceOfStoryWithAudio(t *testing.T) {
	db := openAuditIntegrationTx(t)
	service := &StoryService{storyRepo: repository.NewStoryRepository(db), voiceRepo: repository.NewVoiceRepository(db)}
	a, b := createAudioIntegrationVoice(t, db, "a"), createAudioIntegrationVoice(t, db, "b")
	story := createAudioIntegrationStory(t, db, &a.ID)
	setVoice := func(step string) {
		t.Helper()
		got, err := service.Update(t.Context(), story.ID, &UpdateStoryRequest{VoiceID: &b.ID})
		if err != nil || got.VoiceID == nil || *got.VoiceID != b.ID {
			t.Fatalf("%s: got %+v, %v, want voice %d", step, got, err, b.ID)
		}
	}
	setVoice("change voice without audio")
	if err := db.Model(&story).Updates(map[string]any{"audio_file": "story.wav", "voice_id": nil}).Error; err != nil {
		t.Fatal(err)
	}
	setVoice("first voice with audio")
	setVoice("same voice with audio")
	_, err := service.Update(t.Context(), story.ID, &UpdateStoryRequest{Title: new("Changed"), VoiceID: &a.ID})
	assertConflict(t, err, "story.voice_locked")
	saved, err := service.GetByID(t.Context(), story.ID)
	if err != nil || *saved.VoiceID != b.ID || saved.Title != story.Title {
		t.Fatalf("story after refused update = %+v, %v; want it unchanged", saved, err)
	}
}

// If-Match applies to the story before the restore, not to the revision the
// restore itself makes before the fields are written.
func TestStoryService_RestoreChecksIfMatchOnce(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	_, story := createSelectableDeletedStory(t, db)
	service := &StoryService{
		storyRepo: repository.NewStoryRepository(db),
		voiceRepo: repository.NewVoiceRepository(db),
		txManager: repository.NewTxManager(db),
	}
	var stored models.Story
	if err := db.Unscoped().First(&stored, story.ID).Error; err != nil {
		t.Fatal(err)
	}
	title := "Restored"

	_, err := service.Restore(t.Context(), story.ID, &UpdateStoryRequest{Title: &title, IfMatch: []int64{stored.Revision - 1}}, nil)
	if modified, ok := errors.AsType[*apperrors.ModifiedError](err); !ok || modified.Resource != "Story" {
		t.Fatalf("Restore() with an older revision error = %v, want a Story ModifiedError", err)
	}
	restored, err := service.Restore(t.Context(), story.ID, &UpdateStoryRequest{Title: &title, IfMatch: []int64{stored.Revision}}, nil)
	if err != nil {
		t.Fatalf("Restore() with the current revision error = %v", err)
	}
	if restored.DeletedAt.Valid || restored.Title != title || restored.Revision != stored.Revision+2 {
		t.Fatalf("restored story = %q at revision %d, deleted %v; want %q at revision %d",
			restored.Title, restored.Revision, restored.DeletedAt.Valid, title, stored.Revision+2)
	}
}
