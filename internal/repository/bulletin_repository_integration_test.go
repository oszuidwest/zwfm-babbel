//go:build integration

package repository

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"gorm.io/gorm"
)

// createBulletin inserts a bulletin row that is deleted when the test ends.
func createBulletin(t *testing.T, db *gorm.DB, stationID int64) models.Bulletin {
	t.Helper()
	bulletin := models.Bulletin{StationID: stationID, Filename: t.Name() + ".wav"}
	if err := db.Create(&bulletin).Error; err != nil {
		t.Fatalf("create bulletin: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Delete(&bulletin).Error; err != nil {
			t.Errorf("delete bulletin: %v", err)
		}
	})
	return bulletin
}

func TestBulletinRepositoryIntegration_GetLatestLocalDay(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	station := createBulletinJobStation(t, db)
	repo := NewBulletinRepository(db)
	// Derive local midnight independently of startOfDay so the test checks it.
	today, err := time.ParseInLocation(time.DateOnly, time.Now().Format(time.DateOnly), time.Local)
	if err != nil {
		t.Fatalf("local midnight: %v", err)
	}
	bulletin := createBulletin(t, db, station.ID)

	for _, test := range []struct {
		name      string
		createdAt time.Time
		maxAge    *time.Duration
		wantFound bool
	}{
		{name: "yesterday rejected", createdAt: today.Add(-time.Second), maxAge: new(48 * time.Hour)},
		{name: "yesterday without max age", createdAt: today.Add(-time.Second), wantFound: true},
		{name: "local midnight included", createdAt: today, maxAge: new(48 * time.Hour), wantFound: true},
		{name: "age still enforced", createdAt: today, maxAge: new(time.Duration(0))},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := db.Model(&bulletin).Update("created_at", test.createdAt).Error; err != nil {
				t.Fatalf("set bulletin time: %v", err)
			}
			got, err := repo.GetLatest(t.Context(), station.ID, test.maxAge)
			if test.wantFound {
				if err != nil || got.ID != bulletin.ID {
					t.Fatalf("GetLatest() = %#v, %v; want bulletin %d", got, err, bulletin.ID)
				}
			} else if !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetLatest() = %#v, %v; want ErrNotFound", got, err)
			}
		})
	}
}

func TestAudioRepositoryIntegration_PurgedBulletinHasNoAudio(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	station := createBulletinJobStation(t, db)
	bulletin := createBulletin(t, db, station.ID)
	if err := db.Model(&bulletin).Update("audio_file", "retained.wav").Error; err != nil {
		t.Fatal(err)
	}
	repo := NewAudioRepository(db)
	if path, err := repo.GetFilePath(t.Context(), "bulletins", bulletin.ID, 0); err != nil || path != "retained.wav" {
		t.Fatalf("GetFilePath before purge = %q, %v", path, err)
	}
	if err := NewBulletinRepository(db).MarkFilePurged(t.Context(), bulletin.ID); err != nil {
		t.Fatal(err)
	}
	if path, err := repo.GetFilePath(t.Context(), "bulletins", bulletin.ID, 0); path != "" || !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetFilePath after purge = %q, %v; want not found", path, err)
	}
}

func TestBulletinRepositoryIntegration_NewestIDFirstOnTies(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	station := createBulletinJobStation(t, db)
	bulletins := NewBulletinRepository(db)
	stories := NewStoryRepository(db)
	bulletinIDs := []int64{createBulletin(t, db, station.ID).ID, createBulletin(t, db, station.ID).ID}
	for _, test := range []struct {
		name, table string
		ids         []int64
		first       func(*ListQuery) (int64, error)
	}{
		{name: "bulletin list", table: "bulletins", ids: bulletinIDs, first: func(q *ListQuery) (int64, error) {
			result, err := bulletins.List(t.Context(), q)
			if err != nil || len(result.Data) == 0 {
				return 0, err
			}
			return result.Data[0].ID, nil
		}},
		{name: "latest bulletin", table: "bulletins", ids: bulletinIDs, first: func(*ListQuery) (int64, error) {
			latest, err := bulletins.GetLatest(t.Context(), station.ID, nil)
			if err != nil {
				return 0, err
			}
			return latest.ID, nil
		}},
		{name: "story list", table: "stories", ids: []int64{createIntegrationStory(t, db), createIntegrationStory(t, db)}, first: func(q *ListQuery) (int64, error) {
			result, err := stories.List(t.Context(), q)
			if err != nil || len(result.Data) == 0 {
				return 0, err
			}
			return result.Data[0].ID, nil
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := db.Table(test.table).Where("id IN ?", test.ids).Update("created_at", time.Now().Truncate(time.Second)).Error; err != nil {
				t.Fatalf("set created_at: %v", err)
			}
			query := &ListQuery{Limit: 1, Filters: []FilterCondition{{Field: "id", Operator: FilterIn, Values: []string{
				strconv.FormatInt(test.ids[0], 10), strconv.FormatInt(test.ids[1], 10),
			}}}}
			if got, err := test.first(query); err != nil || got != test.ids[1] {
				t.Fatalf("first = %d, %v; want newest id %d", got, err, test.ids[1])
			}
		})
	}
}
