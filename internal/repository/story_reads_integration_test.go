//go:build integration

package repository

import (
	"fmt"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"gorm.io/gorm"
)

// joinedReadFixture holds a voice, a story with it and one without, created
// in a transaction that is rolled back when the test ends. Every query on tx
// adds one to queries.
type joinedReadFixture struct {
	tx      *gorm.DB
	queries *atomic.Int64
	voice   models.Voice
	stories []models.Story
}

func newJoinedReadFixture(t *testing.T) joinedReadFixture {
	t.Helper()
	tx := testutil.OpenIntegrationTx(t)
	f := joinedReadFixture{tx: tx, queries: new(atomic.Int64), voice: createIntegrationVoice(t, tx)}
	if err := tx.Callback().Query().Before("gorm:query").Register("test:count_story_reads", func(*gorm.DB) {
		f.queries.Add(1)
	}); err != nil {
		t.Fatal(err)
	}
	date := models.Date(time.Now())
	f.stories = []models.Story{
		{Title: "Voice &amp; news", Text: "Text &lt;one&gt;", VoiceID: &f.voice.ID, StartDate: date, EndDate: date},
		{Title: "No &amp; voice", Text: "Text &lt;two&gt;", StartDate: date, EndDate: date},
	}
	if err := f.tx.Create(&f.stories).Error; err != nil {
		t.Fatal(err)
	}
	return f
}

func TestStoryReadsIntegration_GetByIDJoinsVoice(t *testing.T) {
	f := newJoinedReadFixture(t)
	repo := NewStoryRepository(f.tx)
	for i, story := range f.stories {
		t.Run(fmt.Sprintf("story %d", i), func(t *testing.T) {
			f.queries.Store(0)
			got, err := repo.GetByID(t.Context(), story.ID)
			if err != nil {
				t.Fatal(err)
			}
			if count := f.queries.Load(); count != 2 { // The story with its voice, and its recordings.
				t.Fatalf("GetByID queries = %d, want 2", count)
			}
			assertJoinedStory(t, got, story.ID, i == 0, f.voice)
		})
	}
}

// Stories and voices both have id, created_at and updated_at columns, so
// filtering and sorting on them must name the stories table.
func TestStoryReadsIntegration_ListJoinsVoice(t *testing.T) {
	f := newJoinedReadFixture(t)
	first, second := f.stories[0].ID, f.stories[1].ID
	since := []string{time.Now().Add(-time.Hour).Format(time.RFC3339)}
	f.queries.Store(0)
	result, err := NewStoryRepository(f.tx).List(t.Context(), &ListQuery{
		Limit: 20,
		Sort:  []SortField{{Field: "created_at", Direction: SortDesc}, {Field: "updated_at", Direction: SortDesc}, {Field: "id", Direction: SortDesc}},
		Filters: []FilterCondition{
			{Field: "created_at", Operator: FilterGreaterOrEq, Values: since},
			{Field: "updated_at", Operator: FilterGreaterOrEq, Values: since},
			{Field: "id", Operator: FilterIn, Values: []string{strconv.FormatInt(first, 10), strconv.FormatInt(second, 10)}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if count := f.queries.Load(); count != 3 {
		t.Errorf("List queries = %d, want the count, the page and its recordings", count)
	}
	if result.Total != 2 || len(result.Data) != 2 {
		t.Fatalf("total = %d, rows = %d, want 2 each", result.Total, len(result.Data))
	}
	assertJoinedStory(t, &result.Data[0], second, false, f.voice)
	assertJoinedStory(t, &result.Data[1], first, true, f.voice)
}

func assertJoinedStory(t *testing.T, story *models.Story, id int64, hasVoice bool, voice models.Voice) {
	t.Helper()
	if story == nil {
		t.Fatal("story is nil")
	}
	wantTitle, wantText := "No & voice", "Text <two>"
	if hasVoice {
		wantTitle, wantText = "Voice & news", "Text <one>"
		if story.Voice == nil || story.Voice.ID != voice.ID || story.Voice.Name != voice.Name || story.VoiceName != voice.Name {
			t.Fatalf("voice = %+v, voice_name = %q, want %s", story.Voice, story.VoiceName, voice.Name)
		}
	} else if story.Voice != nil || story.VoiceName != "" {
		t.Fatalf("voice = %+v, voice_name = %q, want no voice", story.Voice, story.VoiceName)
	}
	if story.ID != id || story.Title != wantTitle || story.Text != wantText {
		t.Fatalf("story = %+v, want decoded text for %d", story, id)
	}
}

// TestStoryReadsIntegration_ConcurrentListOutsideTransaction runs the count and
// the page on separate connections, with the soft-delete scope each statement
// adds and the voice join of the page.
func TestStoryReadsIntegration_ConcurrentListOutsideTransaction(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	name := t.Name()
	voice := createIntegrationVoice(t, db)
	date := models.Date(time.Now())
	stories := []models.Story{
		{Title: name + " a", VoiceID: &voice.ID, StartDate: date, EndDate: date},
		{Title: name + " b", VoiceID: &voice.ID, StartDate: date, EndDate: date},
		{Title: name + " c", VoiceID: &voice.ID, StartDate: date, EndDate: date},
	}
	if err := db.Create(&stories).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Unscoped().Delete(&stories).Error; err != nil {
			t.Errorf("delete stories: %v", err)
		}
	})
	if err := db.Delete(&stories[2]).Error; err != nil {
		t.Fatal(err)
	}

	repo := NewStoryRepository(db)
	for _, test := range []struct {
		trashed   string
		wantTotal int64
		wantTitle string
	}{
		{trashed: "", wantTotal: 2, wantTitle: name + " b"},
		{trashed: TrashedWith, wantTotal: 3, wantTitle: name + " b"},
		{trashed: TrashedOnly, wantTotal: 1},
	} {
		t.Run("trashed="+test.trashed, func(t *testing.T) {
			result, err := repo.List(t.Context(), &ListQuery{
				Limit: 1, Offset: 1, Trashed: test.trashed,
				Sort:    []SortField{{Field: "title", Direction: SortAsc}},
				Filters: []FilterCondition{{Key: "filter[voice_id]", Field: "voice_id", Operator: FilterEquals, Values: []string{fmt.Sprint(voice.ID)}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if result.Total != test.wantTotal {
				t.Fatalf("total = %d, want %d", result.Total, test.wantTotal)
			}
			if test.wantTitle == "" {
				if len(result.Data) != 0 {
					t.Fatalf("page = %+v, want empty page past the only match", result.Data)
				}
				return
			}
			if len(result.Data) != 1 || result.Data[0].Title != test.wantTitle || result.Data[0].VoiceName != voice.Name {
				t.Fatalf("page = %+v, want %q with voice %q", result.Data, test.wantTitle, voice.Name)
			}
		})
	}
}
