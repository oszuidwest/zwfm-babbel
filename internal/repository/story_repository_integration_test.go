//go:build integration

package repository

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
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
	voice := createIntegrationVoice(t, db)
	id := createRecordedStory(t, db, voice)
	if err := repo.SoftDelete(t.Context(), id, nil, nil); err != nil {
		t.Fatal(err)
	}
	_, err := repo.SaveRecording(t.Context(), id, RecordingUpdate{
		Action: models.AuditActionAudio, VoiceID: voice.ID, AudioFile: "replacement.wav", DurationSeconds: 20,
	})
	deleted, ok := errors.AsType[*StoryDeletedError](err)
	if !ok || deleted.ID != id || deleted.DeletedAt.IsZero() {
		t.Fatalf("SaveRecording after deletion = %v, want deletion timestamp", err)
	}
	if _, err := repo.DeleteRecording(t.Context(), id, voice.ID, nil); !errors.As(err, &deleted) {
		t.Fatalf("DeleteRecording after deletion = %v, want deletion timestamp", err)
	}
	if path, err := NewAudioRepository(db).GetFilePath(t.Context(), "stories", id, voice.ID); err != nil || path != recordingFile(id, voice) {
		t.Fatalf("deleted story audio lookup = %q, %v; want retained original audio", path, err)
	}
	if _, err := repo.SaveRecording(t.Context(), math.MaxInt64, RecordingUpdate{
		Action: models.AuditActionAudio, VoiceID: voice.ID, AudioFile: "replacement.wav", DurationSeconds: 20,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SaveRecording missing = %v, want ErrNotFound", err)
	}
}

// A write that still holds the row lock decides what KeepExisting sees.
func TestStoryRepositoryIntegration_KeepExistingWaitsForRowLock(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	voice := createIntegrationVoice(t, db)
	id := createIntegrationStory(t, db)

	locked := make(chan struct{})
	upload := make(chan error, 1)
	go func() {
		upload <- NewTxManager(db).WithTransaction(t.Context(), func(ctx context.Context) error {
			_, err := repo.SaveRecording(ctx, id, RecordingUpdate{
				Action: models.AuditActionAudio, VoiceID: voice.ID, AudioFile: "upload.wav", DurationSeconds: 2,
			})
			close(locked)
			time.Sleep(200 * time.Millisecond) // Commit after the other write reached the lock.
			return err
		})
	}()
	<-locked

	_, err := repo.SaveRecording(t.Context(), id, RecordingUpdate{
		Action: models.AuditActionTTS, VoiceID: voice.ID, AudioFile: "tts.wav", DurationSeconds: 1, KeepExisting: true,
	})
	if !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("SaveRecording = %v, want ErrDuplicateKey", err)
	}
	if err := <-upload; err != nil {
		t.Fatal(err)
	}
}

// A snapshot from earlier in the transaction must not hide newer audio from KeepExisting.
func TestStoryRepositoryIntegration_KeepExistingIgnoresEarlierSnapshot(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	repo := NewStoryRepository(db)
	voice := createIntegrationVoice(t, db)
	id := createIntegrationStory(t, db)

	err := NewTxManager(db).WithTransaction(t.Context(), func(ctx context.Context) error {
		if _, err := repo.GetByID(ctx, id); err != nil { // Starts the snapshot.
			return err
		}
		if _, err := repo.SaveRecording(t.Context(), id, RecordingUpdate{ // Commits outside the transaction.
			Action: models.AuditActionAudio, VoiceID: voice.ID, AudioFile: "upload.wav", DurationSeconds: 2,
		}); err != nil {
			return err
		}
		_, err := repo.SaveRecording(ctx, id, RecordingUpdate{
			Action: models.AuditActionTTS, VoiceID: voice.ID, AudioFile: "tts.wav", DurationSeconds: 1, KeepExisting: true,
		})
		return err
	})
	if !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("transaction = %v, want ErrDuplicateKey", err)
	}
	saved, err := repo.GetByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Recordings) != 1 || saved.Recordings[0].AudioFile != "upload.wav" {
		t.Fatalf("recordings = %+v, want upload.wav", saved.Recordings)
	}
}

func TestStoryRepositoryIntegration_CalendarDatesAndBulletinSelection(t *testing.T) {
	db := testutil.OpenIntegrationDB(t).Begin()
	if db.Error != nil {
		t.Fatal(db.Error)
	}
	defer db.Rollback()
	station := models.Station{Name: fmt.Sprintf("date-station-%d", time.Now().UnixNano())}
	voice := createIntegrationVoice(t, db)
	if err := db.Create(&station).Error; err != nil {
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
	if _, err := repo.SaveRecording(t.Context(), story.ID, RecordingUpdate{
		Action: models.AuditActionAudio, VoiceID: voice.ID, AudioFile: "calendar.wav", DurationSeconds: 10,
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
			stories, err := repo.GetRecordingsForBulletin(t.Context(), station.ID, tt.date)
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
			err := repo.Update(ctx, id, &StoryUpdate{Title: &first, IfMatch: []string{`"1"`}})
			close(locked)
			time.Sleep(200 * time.Millisecond) // Commit after the other write reached the lock.
			return err
		})
	}()
	<-locked

	if err := repo.Update(t.Context(), id, &StoryUpdate{Title: &second, IfMatch: []string{`"1"`}}); !errors.Is(err, ErrModified) {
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
	voice := createIntegrationVoice(t, db)
	id := createIntegrationStory(t, db)
	checkRevision := func(want int64, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		saved, err := repo.GetByID(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if saved.Revision != want {
			t.Fatalf("revision = %d, want %d", saved.Revision, want)
		}
	}
	// checkAudio also requires SaveRecording to return the revision it left.
	checkAudio := func(want int64, u RecordingUpdate) {
		t.Helper()
		revision, err := repo.SaveRecording(t.Context(), id, u)
		checkRevision(want, err)
		if revision != want {
			t.Fatalf("SaveRecording() = %d, want %d", revision, want)
		}
	}

	active := string(models.StoryStatusActive)
	checkRevision(2, repo.Update(t.Context(), id, &StoryUpdate{Status: &active, StartDate: &yesterday, EndDate: &yesterday}))
	checkRevision(2, repo.Update(t.Context(), id, &StoryUpdate{Status: &active}))
	audio := RecordingUpdate{Action: models.AuditActionAudio, VoiceID: voice.ID, AudioFile: "story.wav", DurationSeconds: 2}
	checkAudio(3, audio)
	checkAudio(4, audio)
	audio.Action = models.AuditActionTTS
	checkAudio(5, audio)
	_, err := repo.ExpireStoriesPastEndDate(t.Context())
	checkRevision(6, err)
}

// A bulletin may play each recording by a voice of the station, and the
// monitoring counts the stories of the voice with the most of them.
func TestStoryRepositoryIntegration_BulletinRecordingsPerVoice(t *testing.T) {
	db := testutil.OpenIntegrationDB(t).Begin()
	if db.Error != nil {
		t.Fatal(db.Error)
	}
	defer db.Rollback()
	station := models.Station{Name: t.Name()}
	if err := db.Create(&station).Error; err != nil {
		t.Fatal(err)
	}
	anna, bart, unlinked := createIntegrationVoice(t, db), createIntegrationVoice(t, db), createIntegrationVoice(t, db)
	for _, voice := range []models.Voice{anna, bart} {
		if err := db.Create(&models.StationVoice{StationID: station.ID, VoiceID: voice.ID}).Error; err != nil {
			t.Fatal(err)
		}
	}
	both, one := createRecordedStory(t, db, anna, bart, unlinked), createRecordedStory(t, db, anna)

	recordings, err := NewStoryRepository(db).GetRecordingsForBulletin(t.Context(), station.ID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, recording := range recordings {
		got = append(got, recording.AudioFile)
	}
	slices.Sort(got)
	want := []string{recordingFile(both, anna), recordingFile(both, bart), recordingFile(one, anna)}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("recordings = %v, want %v", got, want)
	}
	// Four stories, three by Anna and two by Bart.
	createRecordedStory(t, db, anna)
	createRecordedStory(t, db, bart)
	if counted := eligibleStories(t, db, station.ID, time.Now()); counted != 3 {
		t.Errorf("eligible = %d, want Anna's 3 stories", counted)
	}
}

func TestStoryRepositoryIntegration_ListByRecordingVoice(t *testing.T) {
	db := testutil.OpenIntegrationDB(t).Begin()
	if db.Error != nil {
		t.Fatal(db.Error)
	}
	defer db.Rollback()
	anna, bart := createIntegrationVoice(t, db), createIntegrationVoice(t, db)
	both, one := createRecordedStory(t, db, bart, anna), createRecordedStory(t, db, anna)
	list := func(operator FilterOperator) models.Story {
		t.Helper()
		result, err := NewStoryRepository(db).List(t.Context(), &ListQuery{Filters: []FilterCondition{
			{Field: "recorded_by", Operator: operator, Values: []string{fmt.Sprint(bart.ID)}},
			{Field: "title", Operator: FilterEquals, Values: []string{t.Name()}},
		}})
		if err != nil || len(result.Data) != 1 {
			t.Fatalf("recorded_by %s = %+v, %v; want one story", operator, result, err)
		}
		return result.Data[0]
	}

	recorded := list(FilterEquals)
	if got := recorded.Recordings; recorded.ID != both || len(got) != 2 || got[0].VoiceName != anna.Name || got[1].VoiceName != bart.Name ||
		got[0].AudioURL != fmt.Sprintf("/stories/%d/audio?voice_id=%d", both, anna.ID) {
		t.Errorf("recorded by voice %d = %+v, want story %d with both recordings", bart.ID, recorded, both)
	}
	if missing := list(FilterNotEquals); missing.ID != one {
		t.Errorf("still to record by voice %d = story %d, want %d", bart.ID, missing.ID, one)
	}
}

// createRecordedStory creates a story for today, titled after the test, with
// a recording by each voice, and returns its ID.
func createRecordedStory(t *testing.T, db *gorm.DB, voices ...models.Voice) int64 {
	t.Helper()
	repo, today := NewStoryRepository(db), time.Now()
	story, err := repo.Create(t.Context(), &StoryCreateData{
		Title: t.Name(), Text: "News", Status: "active", StartDate: today, EndDate: today, Weekdays: models.WeekdaysAll,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, voice := range voices {
		if _, err := repo.SaveRecording(t.Context(), story.ID, RecordingUpdate{
			Action: models.AuditActionAudio, VoiceID: voice.ID, AudioFile: recordingFile(story.ID, voice), DurationSeconds: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	return story.ID
}

func recordingFile(storyID int64, voice models.Voice) string {
	return fmt.Sprintf("%d_%d.wav", storyID, voice.ID)
}

// createIntegrationVoice creates a voice and removes it on cleanup, after
// stories created later.
func createIntegrationVoice(t *testing.T, db *gorm.DB) models.Voice {
	t.Helper()
	voice := models.Voice{Name: fmt.Sprintf("%s-%d", t.Name(), time.Now().UnixNano())}
	if err := db.Create(&voice).Error; err != nil {
		t.Fatal(err)
	}
	if _, inTx := db.Statement.ConnPool.(gorm.TxCommitter); inTx {
		return voice // The test rolls back the transaction.
	}
	t.Cleanup(func() {
		if err := db.Delete(&voice).Error; err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	return voice
}
