//go:build integration

package repository

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"gorm.io/gorm"
)

func TestStoryRepositoryIntegration_AudioWriteAfterDeletion(t *testing.T) {
	db := testutil.OpenIntegrationDB(t).Begin()
	if db.Error != nil {
		t.Fatal(db.Error)
	}
	defer db.Rollback()
	repo := NewStoryRepository(db)
	date := time.Date(2026, 9, 26, 0, 0, 0, 0, time.Local)
	story, err := repo.Create(t.Context(), &StoryCreateData{
		Title: "Audio write", Text: "News", Status: "active", StartDate: date, EndDate: date, Weekdays: models.WeekdaysAll,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateAudio(t.Context(), story.ID, StoryAudioUpdate{
		Action: models.AuditActionAudio, AudioFile: "original.wav", DurationSeconds: 12,
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SoftDelete(t.Context(), story.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	err = repo.UpdateAudio(t.Context(), story.ID, StoryAudioUpdate{
		Action: models.AuditActionAudio, AudioFile: "replacement.wav", DurationSeconds: 20,
	})
	deleted, ok := errors.AsType[*StoryDeletedError](err)
	if !ok || deleted.ID != story.ID || deleted.DeletedAt.IsZero() {
		t.Fatalf("UpdateAudio after deletion = %v, want deletion timestamp", err)
	}
	var saved models.Story
	if err := db.Unscoped().First(&saved, story.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.AudioFile != "original.wav" || saved.DurationSeconds == nil || *saved.DurationSeconds != 12 {
		t.Fatalf("deleted story audio changed: %+v", saved)
	}
	if path, err := NewAudioRepository(db).GetFilePath(t.Context(), "stories", story.ID); err != nil || path != "original.wav" {
		t.Fatalf("deleted story audio lookup = %q, %v; want retained original audio", path, err)
	}
	if err := repo.UpdateAudio(t.Context(), math.MaxInt64, StoryAudioUpdate{
		Action: models.AuditActionAudio, AudioFile: "replacement.wav", DurationSeconds: 20,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateAudio missing = %v, want ErrNotFound", err)
	}
}

// A write that still holds the row lock decides what KeepExisting sees.
func TestStoryRepositoryIntegration_KeepExistingWaitsForRowLock(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	date := time.Date(2026, 9, 26, 0, 0, 0, 0, time.Local)
	story, err := repo.Create(t.Context(), &StoryCreateData{
		Title: "Row lock", Text: "News", Status: "active", StartDate: date, EndDate: date, Weekdays: models.WeekdaysAll,
	})
	if err != nil {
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

	locked := make(chan struct{})
	upload := make(chan error, 1)
	go func() {
		upload <- NewTxManager(db).WithTransaction(t.Context(), func(ctx context.Context) error {
			err := repo.UpdateAudio(ctx, story.ID, StoryAudioUpdate{
				Action: models.AuditActionAudio, AudioFile: "upload.wav", DurationSeconds: 2,
			})
			close(locked)
			time.Sleep(200 * time.Millisecond) // Commit after the other write reached the lock.
			return err
		})
	}()
	<-locked

	err = repo.UpdateAudio(t.Context(), story.ID, StoryAudioUpdate{
		Action: models.AuditActionTTS, AudioFile: "tts.wav", DurationSeconds: 1, KeepExisting: true,
	})
	if !errors.Is(err, ErrStoryHasAudio) {
		t.Fatalf("UpdateAudio = %v, want ErrStoryHasAudio", err)
	}
	if err := <-upload; err != nil {
		t.Fatal(err)
	}
}

// A snapshot from earlier in the transaction must not hide newer audio from KeepExisting.
func TestStoryRepositoryIntegration_KeepExistingIgnoresEarlierSnapshot(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	date := time.Date(2026, 9, 26, 0, 0, 0, 0, time.Local)
	story, err := repo.Create(t.Context(), &StoryCreateData{
		Title: "Snapshot", Text: "News", Status: "active", StartDate: date, EndDate: date, Weekdays: models.WeekdaysAll,
	})
	if err != nil {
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

	err = NewTxManager(db).WithTransaction(t.Context(), func(ctx context.Context) error {
		if _, err := repo.GetByID(ctx, story.ID); err != nil { // Starts the snapshot.
			return err
		}
		if err := repo.UpdateAudio(t.Context(), story.ID, StoryAudioUpdate{ // Commits outside the transaction.
			Action: models.AuditActionAudio, AudioFile: "upload.wav", DurationSeconds: 2,
		}); err != nil {
			return err
		}
		return repo.UpdateAudio(ctx, story.ID, StoryAudioUpdate{
			Action: models.AuditActionTTS, AudioFile: "tts.wav", DurationSeconds: 1, KeepExisting: true,
		})
	})
	if !errors.Is(err, ErrStoryHasAudio) {
		t.Fatalf("transaction = %v, want ErrStoryHasAudio", err)
	}
	saved, err := repo.GetByID(t.Context(), story.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.AudioFile != "upload.wav" {
		t.Fatalf("audio_file = %q, want upload.wav", saved.AudioFile)
	}
}

func TestStoryRepositoryIntegration_CalendarDatesAndBulletinSelection(t *testing.T) {
	db := testutil.OpenIntegrationDB(t).Begin()
	if db.Error != nil {
		t.Fatal(db.Error)
	}
	defer db.Rollback()
	station := models.Station{Name: fmt.Sprintf("date-station-%d", time.Now().UnixNano())}
	voice := models.Voice{Name: fmt.Sprintf("date-voice-%d", time.Now().UnixNano())}
	if err := db.Create(&station).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&voice).Error; err != nil {
		t.Fatal(err)
	}
	stationVoice := models.StationVoice{StationID: station.ID, VoiceID: voice.ID}
	if err := db.Create(&stationVoice).Error; err != nil {
		t.Fatal(err)
	}
	repo := NewStoryRepository(db)
	date := time.Date(2026, 9, 26, 0, 0, 0, 0, time.FixedZone("CEST", 2*60*60))
	story, err := repo.Create(t.Context(), &StoryCreateData{
		Title: "Calendar day", Text: "News", VoiceID: &voice.ID, Status: "active",
		StartDate: date, EndDate: date, Weekdays: models.WeekdaySaturday,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateAudio(t.Context(), story.ID, StoryAudioUpdate{
		Action: models.AuditActionAudio, AudioFile: "calendar.wav", DurationSeconds: 10,
	}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		date time.Time
		want int
	}{
		{name: "before range", date: date.AddDate(0, 0, -7), want: 0},
		{name: "inclusive range at midnight", date: date, want: 1},
		{name: "inclusive range late in day", date: date.Add(23 * time.Hour), want: 1},
		{name: "after range", date: date.AddDate(0, 0, 7), want: 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stories, err := repo.GetStoriesForBulletin(t.Context(), station.ID, tt.date, 5)
			if err != nil {
				t.Fatal(err)
			}
			// The station status counts by the same rules.
			if counted := eligibleStories(t, db, station.ID, tt.date); len(stories) != tt.want || counted != tt.want {
				t.Fatalf("selected %d and counted %d stories, want %d", len(stories), counted, tt.want)
			}
			if tt.want == 1 && (stories[0].StationVoiceID != stationVoice.ID || stories[0].ID != story.ID) {
				t.Fatalf("unexpected selected story: %+v", stories[0])
			}
		})
	}
}

func eligibleStories(t *testing.T, db *gorm.DB, stationID int64, date time.Time) int {
	t.Helper()
	statuses, err := NewStationRepository(db).Statuses(t.Context(), date)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range statuses {
		if status.ID == stationID {
			return status.Eligible
		}
	}
	t.Fatalf("no status for station %d", stationID)
	return 0
}

// An update gets local midnight; the UTC session must not store the day before.
func TestStoryRepositoryIntegration_UpdateStoresCalendarDates(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	id := createIntegrationStory(t, db)
	date := time.Date(2026, 9, 27, 0, 0, 0, 0, time.FixedZone("CEST", 2*60*60))
	if err := NewStoryRepository(db).Update(t.Context(), id, &StoryUpdate{StartDate: (*models.Date)(&date), EndDate: (*models.Date)(&date)}); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := db.Raw("SELECT CONCAT(start_date, '/', end_date) FROM stories WHERE id = ?", id).Scan(&stored).Error; err != nil {
		t.Fatal(err)
	}
	if stored != "2026-09-27/2026-09-27" {
		t.Fatalf("stored dates = %s, want 2026-09-27/2026-09-27", stored)
	}
}

// An end date before the stored start is refused under the row lock.
func TestStoryRepositoryIntegration_UpdateRefusesEndBeforeStoredStart(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	yesterday := models.Date(time.Now().AddDate(0, 0, -1))
	if err := NewStoryRepository(db).Update(t.Context(), createIntegrationStory(t, db), &StoryUpdate{EndDate: &yesterday}); !errors.Is(err, ErrStoryDateOrder) {
		t.Fatalf("Update() = %v, want ErrStoryDateOrder", err)
	}
}

// A deleted story without a delete event, such as one deleted before auditing, is not restored.
func TestStoryRepositoryIntegration_ConditionalRestoreFailsClosed(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	id := createIntegrationStory(t, db)
	if err := db.Model(&models.Story{}).Where("id = ?", id).Update("deleted_at", time.Now()).Error; err != nil {
		t.Fatal(err)
	}
	eventID := int64(math.MaxInt64)
	if err := repo.Restore(t.Context(), id, nil, &eventID, nil); !errors.Is(err, ErrDeleteEventMismatch) {
		t.Fatalf("Restore = %v, want ErrDeleteEventMismatch", err)
	}
	assertStoryDeleted(t, db, id, true)
}

// A delete committed after the transaction's snapshot must still stop a stale conditional restore.
func TestStoryRepositoryIntegration_ConditionalRestoreIgnoresEarlierSnapshot(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	id := createIntegrationStory(t, db)
	if err := repo.SoftDelete(t.Context(), id, nil, nil); err != nil {
		t.Fatal(err)
	}
	staleEvent := lastStoryAuditEvent(t, db, id, 1, models.AuditActionDelete).ID
	if err := repo.Restore(t.Context(), id, nil, nil, nil); err != nil {
		t.Fatal(err)
	}

	err := NewTxManager(db).WithTransaction(t.Context(), func(ctx context.Context) error {
		if _, err := repo.GetByID(ctx, id); err != nil { // Starts the snapshot.
			return err
		}
		if err := repo.SoftDelete(t.Context(), id, nil, nil); err != nil { // Commits outside the transaction.
			return err
		}
		return repo.Restore(ctx, id, nil, &staleEvent, nil)
	})
	if !errors.Is(err, ErrDeleteEventMismatch) {
		t.Fatalf("transaction = %v, want ErrDeleteEventMismatch", err)
	}
	assertStoryDeleted(t, db, id, true)
}

// A repeated delete in a transaction whose snapshot predates a newer delete records no event,
// so the latest delete event stays the current deletion.
func TestStoryRepositoryIntegration_RepeatedDeleteIgnoresEarlierSnapshot(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	id := createIntegrationStory(t, db)
	// An hour ago, so the newer deletion differs at deleted_at's second precision.
	if err := db.Model(&models.Story{}).Where("id = ?", id).Update("deleted_at", time.Now().Add(-time.Hour)).Error; err != nil {
		t.Fatal(err)
	}

	err := NewTxManager(db).WithTransaction(t.Context(), func(ctx context.Context) error {
		_, err := repo.GetByIDForWrite(ctx, id) // Starts the snapshot.
		if _, ok := errors.AsType[*StoryDeletedError](err); !ok {
			return fmt.Errorf("GetByIDForWrite = %w, want StoryDeletedError", err)
		}
		if err := repo.Restore(t.Context(), id, nil, nil, nil); err != nil { // Commits outside the transaction.
			return err
		}
		if err := repo.SoftDelete(t.Context(), id, nil, nil); err != nil {
			return err
		}
		return repo.SoftDelete(ctx, id, nil, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	lastStoryAuditEvent(t, db, id, 2, models.AuditActionDelete)
}

// In a transaction whose snapshot still shows the story live, writes see a delete
// committed since: a repeated delete succeeds without an event, as it does outside
// a transaction, and an update reports the story deleted.
func TestStoryRepositoryIntegration_WritesSeeDeleteAfterSnapshot(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	id := createIntegrationStory(t, db)

	err := NewTxManager(db).WithTransaction(t.Context(), func(ctx context.Context) error {
		if _, err := repo.GetByID(ctx, id); err != nil { // Starts the snapshot.
			return err
		}
		if err := repo.SoftDelete(t.Context(), id, nil, nil); err != nil { // Commits outside the transaction.
			return err
		}
		if err := repo.SoftDelete(ctx, id, nil, nil); err != nil {
			return err
		}
		title := "Changed"
		err := repo.Update(ctx, id, &StoryUpdate{Title: &title})
		if _, ok := errors.AsType[*StoryDeletedError](err); !ok {
			return fmt.Errorf("Update = %w, want StoryDeletedError", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	lastStoryAuditEvent(t, db, id, 1, models.AuditActionDelete)
}

func assertStoryDeleted(t *testing.T, db *gorm.DB, id int64, want bool) {
	t.Helper()
	var story models.Story
	if err := db.Unscoped().Select("deleted_at").First(&story, id).Error; err != nil {
		t.Fatal(err)
	}
	if story.DeletedAt.Valid != want {
		t.Fatalf("story %d deleted = %v, want %v", id, story.DeletedAt.Valid, want)
	}
}

func storyRevision(t *testing.T, db *gorm.DB, id int64) int64 {
	t.Helper()
	var revision int64
	if err := db.Table("stories").Where("id = ?", id).Pluck("revision", &revision).Error; err != nil {
		t.Fatal(err)
	}
	return revision
}

// Each write with If-Match runs only on a revision it lists, and moves the story to the next one.
func TestStoryRepositoryIntegration_IfMatchRefusesAnotherRevision(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	id := createIntegrationStory(t, db)
	first, second := "First", "Second"

	if err := repo.Update(t.Context(), id, &StoryUpdate{Title: &first, IfMatch: []int64{1}}); err != nil {
		t.Fatal(err)
	}
	if err := repo.Update(t.Context(), id, &StoryUpdate{Title: &second, IfMatch: []int64{1}}); !errors.Is(err, ErrModified) {
		t.Fatalf("Update with revision 1 = %v, want ErrModified", err)
	}
	if err := repo.Update(t.Context(), id, &StoryUpdate{Title: &second, IfMatch: []int64{}}); !errors.Is(err, ErrModified) {
		t.Fatalf("Update with no revision = %v, want ErrModified", err)
	}
	if err := repo.SoftDelete(t.Context(), id, nil, []int64{1}); !errors.Is(err, ErrModified) {
		t.Fatalf("SoftDelete with revision 1 = %v, want ErrModified", err)
	}
	assertStoryDeleted(t, db, id, false)
	if err := repo.SoftDelete(t.Context(), id, nil, []int64{1, 2}); err != nil {
		t.Fatal(err)
	}
	if err := repo.Restore(t.Context(), id, nil, nil, []int64{2}); !errors.Is(err, ErrModified) {
		t.Fatalf("Restore with revision 2 = %v, want ErrModified", err)
	}
	assertStoryDeleted(t, db, id, true)
	if err := repo.Restore(t.Context(), id, nil, nil, []int64{3}); err != nil {
		t.Fatal(err)
	}

	saved, err := repo.GetByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Title != first || saved.Revision != 4 {
		t.Fatalf("story = %q at revision %d, want %q at revision 4", saved.Title, saved.Revision, first)
	}
}

// The revision check runs under the row lock, so of two writes that read the
// same revision, the one that waits for the lock is refused.
func TestStoryRepositoryIntegration_IfMatchWaitsForRowLock(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	id := createIntegrationStory(t, db)
	first, second := "First", "Second"

	locked := make(chan struct{})
	update := make(chan error, 1)
	go func() {
		update <- NewTxManager(db).WithTransaction(t.Context(), func(ctx context.Context) error {
			err := repo.Update(ctx, id, &StoryUpdate{Title: &first, IfMatch: []int64{1}})
			close(locked)
			time.Sleep(200 * time.Millisecond) // Commit after the other write reached the lock.
			return err
		})
	}()
	<-locked

	if err := repo.Update(t.Context(), id, &StoryUpdate{Title: &second, IfMatch: []int64{1}}); !errors.Is(err, ErrModified) {
		t.Fatalf("Update = %v, want ErrModified", err)
	}
	if err := <-update; err != nil {
		t.Fatal(err)
	}
	saved, err := repo.GetByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Title != first {
		t.Fatalf("title = %q, want %q", saved.Title, first)
	}
}

// Every recorded change raises the revision, including new audio that
// changes no column and the scheduled expiry; a write that changes nothing does not.
func TestStoryRepositoryIntegration_RevisionCountsRecordedChanges(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	yesterday := models.Date(time.Now().AddDate(0, 0, -1))
	id := createIntegrationStory(t, db)
	active := string(models.StoryStatusActive)
	if err := repo.Update(t.Context(), id, &StoryUpdate{Status: &active, StartDate: &yesterday, EndDate: &yesterday}); err != nil {
		t.Fatal(err)
	}
	want := int64(2)

	steps := []struct {
		name   string
		write  func() error
		raises bool
	}{
		{"unchanged title", func() error {
			title := "Integration story"
			return repo.Update(t.Context(), id, &StoryUpdate{Title: &title})
		}, false},
		{"audio", func() error {
			return repo.UpdateAudio(t.Context(), id, StoryAudioUpdate{Action: models.AuditActionAudio, AudioFile: "story.wav", DurationSeconds: 2})
		}, true},
		{"same audio again", func() error {
			return repo.UpdateAudio(t.Context(), id, StoryAudioUpdate{Action: models.AuditActionAudio, AudioFile: "story.wav", DurationSeconds: 2})
		}, true},
		{"expiry", func() error {
			_, err := repo.ExpireStoriesPastEndDate(t.Context())
			return err
		}, true},
	}
	for _, step := range steps {
		if err := step.write(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if step.raises {
			want++
		}
		if got := storyRevision(t, db, id); got != want {
			t.Fatalf("after %s: revision = %d, want %d", step.name, got, want)
		}
	}
}
