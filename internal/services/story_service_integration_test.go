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
// saving a recording and its publication.
type probingStoryRepository struct {
	*repository.StoryRepository
	probe func()
}

func (r probingStoryRepository) Restore(ctx context.Context, id int64, actorUserID, deleteEventID *int64, ifMatch []string) error {
	err := r.StoryRepository.Restore(ctx, id, actorUserID, deleteEventID, ifMatch)
	r.probe()
	return err
}

func (r probingStoryRepository) SaveRecording(ctx context.Context, id int64, u repository.RecordingUpdate) (int64, error) {
	revision, err := r.StoryRepository.SaveRecording(ctx, id, u)
	r.probe()
	return revision, err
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
				midRestore, err = reader.GetRecordingsForBulletin(context.Background(), station.ID, today)
				if err != nil {
					t.Errorf("GetRecordingsForBulletin() during restore: %v", err)
				}
			},
		},
		voiceRepo: repository.NewVoiceRepository(db),
		txManager: repository.NewTxManager(db),
	}

	actor := int64(307)
	restored, err := service.Restore(t.Context(), story.ID, &UpdateStoryRequest{ActorUserID: &actor, StartDate: &start, EndDate: &start}, nil, nil)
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
	selected, err := reader.GetRecordingsForBulletin(t.Context(), station.ID, later)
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
	_, err := service.Restore(t.Context(), story.ID, &UpdateStoryRequest{StartDate: &start, EndDate: &end}, nil, nil)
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
	voice := createNamedVoice(t, db, t.Name())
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
		} {
			if err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	if _, err := repo.SaveRecording(t.Context(), story.ID, repository.RecordingUpdate{
		Action: models.AuditActionAudio, VoiceID: voice.ID, AudioFile: "restore.wav", DurationSeconds: 10,
	}); err != nil {
		t.Fatal(err)
	}
	if selected, err := repo.GetRecordingsForBulletin(t.Context(), station.ID, today); err != nil || !containsStory(selected, story.ID) {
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

// An update reads its answer before it commits, so the revision in the answer
// is its own and never that of a write landing right after it.
func TestStoryService_UpdateAnswersWithItsOwnRevision(t *testing.T) {
	db, outside := testutil.OpenIntegrationDB(t), testutil.OpenIntegrationDB(t)
	story := createAudioIntegrationStory(t, db, nil)
	if err := db.Callback().Query().Before("gorm:query").Register("test:committed_revision", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*models.Story); !ok {
			return
		}
		var committed int64
		if err := outside.Table("stories").Select("revision").Where("id = ?", story.ID).Scan(&committed).Error; err != nil || committed != story.Revision {
			t.Errorf("revision outside the update before its answer = %d (%v), want %d", committed, err, story.Revision)
		}
	}); err != nil {
		t.Fatal(err)
	}
	service := &StoryService{storyRepo: repository.NewStoryRepository(db), txManager: repository.NewTxManager(db)}

	saved, err := service.Update(t.Context(), story.ID, &UpdateStoryRequest{Title: new("Own edit")})
	if err != nil || saved.Revision != story.Revision+1 {
		t.Fatalf("Update() = revision %v, %v; want %d", saved, err, story.Revision+1)
	}
}

func TestStoryService_UnknownVoice(t *testing.T) {
	db := testutil.OpenIntegrationTx(t)
	live, deleted := createAudioIntegrationStory(t, db, nil), createAudioIntegrationStory(t, db, nil)
	if err := db.Delete(&deleted).Error; err != nil {
		t.Fatal(err)
	}
	service := &StoryService{storyRepo: repository.NewStoryRepository(db)}
	unknown, today := int64(424242), time.Now().Format(time.DateOnly)

	_, createErr := service.Create(t.Context(), &CreateStoryRequest{Title: t.Name(), VoiceID: &unknown, StartDate: today, EndDate: today})
	_, updateErr := service.Update(t.Context(), live.ID, &UpdateStoryRequest{VoiceID: &unknown})
	for name, err := range map[string]error{"Create": createErr, "Update": updateErr} {
		if invalid, ok := errors.AsType[*apperrors.ValidationError](err); !ok || invalid.Errors[0].Field != "voice_id" || invalid.Errors[0].Code != apperrors.CodeNotFound {
			t.Errorf("%s() with an unknown voice = %v, want voice_id not_found", name, err)
		}
	}
	// A missing or deleted story wins from the unknown voice and a stale ETag.
	_, err := service.Update(t.Context(), deleted.ID, &UpdateStoryRequest{VoiceID: &unknown, IfMatch: []string{`"stale"`}})
	if _, ok := errors.AsType[*repository.StoryDeletedError](err); !ok {
		t.Errorf("Update() of a deleted story = %v, want StoryDeletedError", err)
	}
	_, err = service.Update(t.Context(), deleted.ID+1000, &UpdateStoryRequest{VoiceID: &unknown})
	if missing, ok := errors.AsType[*apperrors.NotFoundError](err); !ok || missing.Resource != "Story" {
		t.Errorf("Update() of a missing story = %v, want Story not found", err)
	}
}
