//go:build integration

package services

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"gorm.io/gorm"
)

// recordingFixture is a story of the own voice, with the story service and a
// second voice.
type recordingFixture struct {
	db         *gorm.DB
	service    *StoryService
	own, other models.Voice
	story      models.Story
}

func newRecordingFixture(t *testing.T) *recordingFixture {
	t.Helper()
	db := testutil.OpenIntegrationDB(t)
	f := &recordingFixture{db: db, service: newAudioIntegrationService(t, db),
		own: createNamedVoice(t, db, t.Name()+"/own"), other: createNamedVoice(t, db, t.Name()+"/other")}
	f.story = createAudioIntegrationStory(t, db, &f.own.ID)
	return f
}

// record publishes a take of source by voiceID and returns the story's
// revision after it.
func (f *recordingFixture) record(t *testing.T, voiceID int64, source string) int64 {
	t.Helper()
	revision, err := f.service.ProcessRecording(t.Context(), f.story.ID, voiceID, audioFixture(t, f.service, source), nil)
	if err != nil {
		t.Fatalf("ProcessRecording(voice %d) = %v", voiceID, err)
	}
	return revision
}

// Each voice's take lands with that voice: the story's own voice in the story
// audio, any other in a recording of its own, which lists, serves and
// replaces on its own.
func TestStoryRecordings(t *testing.T) {
	f := newRecordingFixture(t)
	ctx, story := t.Context(), f.story
	f.record(t, f.own.ID, "sine=frequency=440:duration=1")
	f.record(t, f.other.ID, "sine=frequency=880:duration=2")

	recordings, err := f.service.ListRecordings(ctx, story.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(recordings) != 2 || !recordings[0].IsStoryVoice || recordings[0].VoiceID != f.own.ID ||
		recordings[1].IsStoryVoice || recordings[1].VoiceID != f.other.ID || recordings[1].VoiceName != f.other.Name {
		t.Fatalf("recordings = %+v, want the story audio of the own voice, then the other voice", recordings)
	}
	if file, err := f.service.RecordingFile(ctx, story.ID, f.own.ID); err != nil || file != utils.StoryFilename(story.ID) {
		t.Fatalf("RecordingFile(own) = %q, %v; want the story audio", file, err)
	}
	first, err := f.service.RecordingFile(ctx, story.ID, f.other.ID)
	if err != nil || !strings.HasPrefix(first, utils.RecordingPrefix) {
		t.Fatalf("RecordingFile(other) = %q, %v; want a recording file", first, err)
	}
	if _, err := os.Stat(filepath.Join(f.service.config.Audio.ProcessedPath, first)); err != nil {
		t.Fatalf("recording file: %v", err)
	}

	f.record(t, f.other.ID, "sine=frequency=660:duration=1")
	if again, err := f.service.RecordingFile(ctx, story.ID, f.other.ID); err != nil || again == first {
		t.Fatalf("RecordingFile after a new take = %q, %v; want a new file", again, err)
	}
}

// A recording of another voice deletes, and keeps its voice until then; the
// story audio does not delete through the recording routes. Each take and the
// removal raise the story's revision and return it, as new story audio does;
// a refused removal leaves it.
func TestDeleteStoryRecording(t *testing.T) {
	f := newRecordingFixture(t)
	ctx, story := t.Context(), f.story
	want := story.Revision
	checkRevision := func(revision int64) {
		t.Helper()
		stored, err := f.service.GetByID(ctx, story.ID)
		if err != nil {
			t.Fatal(err)
		}
		if revision != want || stored.Revision != want {
			t.Fatalf("revision returned %d and stored %d, want %d", revision, stored.Revision, want)
		}
	}
	for _, voiceID := range []int64{f.own.ID, f.other.ID} {
		want++
		checkRevision(f.record(t, voiceID, "sine=frequency=440:duration=1"))
	}

	if _, err := f.service.DeleteRecording(ctx, story.ID, f.own.ID, nil); !isConflict(err, "story.voice_recording") {
		t.Fatalf("DeleteRecording(own) = %v, want story.voice_recording", err)
	}
	if err := (&VoiceService{repo: repository.NewVoiceRepository(f.db)}).Delete(ctx, f.other.ID); !isDependency(err) {
		t.Fatalf("deleting a voice with a recording = %v, want a dependency error", err)
	}
	revision, err := f.service.DeleteRecording(ctx, story.ID, f.other.ID, nil)
	if err != nil {
		t.Fatalf("DeleteRecording(other) = %v", err)
	}
	want++
	checkRevision(revision)
	if _, err := f.service.DeleteRecording(ctx, story.ID, f.other.ID, nil); !isNotFound(err) {
		t.Fatalf("DeleteRecording(other) again = %v, want not found", err)
	}
	checkRevision(want)
	if _, err := f.service.RecordingFile(ctx, story.ID, f.other.ID); !isNotFound(err) {
		t.Fatalf("RecordingFile after delete = %v, want not found", err)
	}

	var changes []string
	if err := f.db.Model(&models.AuditEvent{}).Where("entity_type = ? AND entity_id = ?", models.AuditEntityStory, story.ID).
		Order("id").Pluck("changes", &changes).Error; err != nil {
		t.Fatal(err)
	}
	if len(changes) != 3 || !strings.Contains(changes[1], `"recording"`) || !strings.Contains(changes[2], `"recording"`) {
		t.Fatalf("audit changes = %q, want story audio, recording and removal", changes)
	}
}

// The first take of a story without audio becomes its story audio in the
// voice that recorded it, as an upload with voice_id does.
func TestStoryRecordingFirstTakeIsTheStoryAudio(t *testing.T) {
	f := newRecordingFixture(t)
	f.record(t, f.other.ID, "sine=frequency=440:duration=1")
	got, err := f.service.GetByID(t.Context(), f.story.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.VoiceID == nil || *got.VoiceID != f.other.ID || got.AudioFile != utils.StoryFilename(f.story.ID) {
		t.Fatalf("story voice %v, audio %q; want the reader's story audio", got.VoiceID, got.AudioFile)
	}
}

// Story audio in a voice supersedes that voice's separate recording.
func TestStoryAudioReplacesTheVoicesRecording(t *testing.T) {
	f := newRecordingFixture(t)
	ctx := t.Context()
	f.record(t, f.own.ID, "sine=frequency=440:duration=1")
	f.record(t, f.other.ID, "sine=frequency=440:duration=1")
	if _, err := f.service.ProcessAudio(ctx, f.story.ID, audioFixture(t, f.service, "sine=frequency=880:duration=1"), &f.other.ID, nil); err != nil {
		t.Fatal(err)
	}
	recordings, err := f.service.ListRecordings(ctx, f.story.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(recordings) != 1 || !recordings[0].IsStoryVoice || recordings[0].VoiceID != f.other.ID {
		t.Fatalf("recordings = %+v, want only the story audio of the other voice", recordings)
	}
}

func isConflict(err error, code string) bool {
	conflict, ok := errors.AsType[*apperrors.ConflictError](err)
	return ok && conflict.Code == code
}

func isDependency(err error) bool {
	_, ok := errors.AsType[*apperrors.DependencyError](err)
	return ok
}

func isNotFound(err error) bool {
	_, ok := errors.AsType[*apperrors.NotFoundError](err)
	return ok
}

// needs_recording_by keeps the stories a voice has recorded neither as the
// story audio nor as a recording of its own; with the status and date
// filters a recording session uses, the current draft and active ones.
func TestNeedsRecordingByFilter(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := &StoryService{storyRepo: repository.NewStoryRepository(db)}
	own := createNamedVoice(t, db, t.Name()+"/own")
	other := createNamedVoice(t, db, t.Name()+"/other")
	ctx := t.Context()

	// The filter reads only stored rows, so no audio is processed.
	stories := map[string]models.Story{}
	for _, name := range []string{"recorded by own", "unrecorded", "recorded by both", "expired", "future", "deleted"} {
		story := createAudioIntegrationStory(t, db, &own.ID)
		stories[name] = story
		if name != "unrecorded" {
			if err := db.Model(&story).Update("audio_file", utils.StoryFilename(story.ID)).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := db.Create(&models.StoryRecording{StoryID: stories["recorded by both"].ID, VoiceID: other.ID,
		AudioFile: utils.NewRecordingFilename(stories["recorded by both"].ID, other.ID), DurationSeconds: 1}).Error; err != nil {
		t.Fatal(err)
	}
	tomorrow := models.Date(time.Now().AddDate(0, 0, 1))
	for _, update := range []struct {
		name   string
		column string
		value  any
	}{{"expired", "status", models.StoryStatusExpired}, {"future", "start_date", tomorrow}, {"future", "end_date", tomorrow}} {
		if err := db.Model(&models.Story{}).Where("id = ?", stories[update.name].ID).Update(update.column, update.value).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := service.SoftDelete(ctx, stories["deleted"].ID, nil, nil); err != nil {
		t.Fatal(err)
	}

	ids := make([]string, 0, len(stories))
	names := map[int64]string{}
	for name, story := range stories {
		ids = append(ids, strconv.FormatInt(story.ID, 10))
		names[story.ID] = name
	}
	needs := func(voiceID int64) []string {
		t.Helper()
		today := time.Now().Format(time.DateOnly)
		result, err := service.List(ctx, &repository.ListQuery{Limit: 100, Filters: []repository.FilterCondition{
			{Field: "id", Operator: repository.FilterIn, Values: ids},
			{Field: "status", Operator: repository.FilterIn, Values: []string{"draft", "active"}},
			{Field: "start_date", Operator: repository.FilterLessOrEq, Values: []string{today}},
			{Field: "end_date", Operator: repository.FilterGreaterOrEq, Values: []string{today}},
			{Field: "needs_recording_by", Operator: repository.FilterEquals, Values: []string{strconv.FormatInt(voiceID, 10)}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, story := range result.Data {
			got = append(got, names[story.ID])
		}
		slices.Sort(got)
		return got
	}
	if got, want := needs(own.ID), []string{"unrecorded"}; !slices.Equal(got, want) {
		t.Errorf("needs_recording_by own = %v, want %v", got, want)
	}
	if got, want := needs(other.ID), []string{"recorded by own", "unrecorded"}; !slices.Equal(got, want) {
		t.Errorf("needs_recording_by other = %v, want %v", got, want)
	}

	_, err := service.List(ctx, &repository.ListQuery{Limit: 10, Filters: []repository.FilterCondition{
		{Key: "filter[needs_recording_by][gt]", Field: "needs_recording_by", Operator: repository.FilterGreaterThan, Values: []string{"1"}},
	}})
	if _, ok := errors.AsType[*repository.InvalidFilterError](err); !ok {
		t.Errorf("needs_recording_by with gt = %v, want an invalid filter", err)
	}
}
