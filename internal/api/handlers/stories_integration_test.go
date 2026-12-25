//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/services"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"gorm.io/gorm"
)

// A client that sends the ETag it read in If-Match cannot overwrite a change
// made since; a client without If-Match writes unconditionally.
func TestStoryIfMatchIntegration(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	story := models.Story{Title: t.Name(), Text: "News", StartDate: models.Date(time.Now()), EndDate: models.Date(time.Now())}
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
	h := NewHandlers(HandlersDeps{StorySvc: services.NewStoryService(services.StoryServiceDeps{
		StoryRepo: repository.NewStoryRepository(db), PronunciationInjector: &services.PronunciationInjector{}, TxManager: repository.NewTxManager(db),
	})})
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/stories/:id", h.GetStory)
	router.PUT("/stories/:id", h.UpdateStory)
	router.PATCH("/stories/:id", h.UpdateStoryStatus)
	router.DELETE("/stories/:id", h.DeleteStory)
	path := "/stories/" + strconv.FormatInt(story.ID, 10)
	send := func(method, ifMatch, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		if ifMatch != "" {
			request.Header.Set("If-Match", ifMatch)
		}
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		return recorder
	}
	expect := func(recorder *httptest.ResponseRecorder, status int, etag string) {
		t.Helper()
		if recorder.Code != status || recorder.Header().Get("ETag") != etag {
			t.Fatalf("response = %d with ETag %q, want %d with ETag %q; body=%s",
				recorder.Code, recorder.Header().Get("ETag"), status, etag, recorder.Body.String())
		}
	}

	expect(send(http.MethodGet, "", ""), http.StatusOK, `"1"`)

	// Knabbel saves with the ETag it read.
	expect(send(http.MethodPut, `"1"`, `{"text":"Newsroom edit"}`), http.StatusOK, `"2"`)
	// The WordPress plugin saves with the ETag it read before that.
	stale := send(http.MethodPut, `"1"`, `{"is_breaking":true}`)
	expect(stale, http.StatusPreconditionFailed, "")
	if problem := decodeProblem(t, stale); problem.Code != "story.modified" {
		t.Fatalf("code = %q, want story.modified", problem.Code)
	}
	expect(send(http.MethodPatch, `"1"`, `{"status":"active"}`), http.StatusPreconditionFailed, "")
	expect(send(http.MethodPatch, `"1"`, `{"deleted_at":"now"}`), http.StatusPreconditionFailed, "")
	// A weak tag never matches.
	expect(send(http.MethodDelete, `W/"2"`, ""), http.StatusPreconditionFailed, "")
	expect(send(http.MethodGet, "", ""), http.StatusOK, `"2"`)

	// A write without If-Match, or with *, is unconditional.
	expect(send(http.MethodPut, "", `{"is_breaking":true}`), http.StatusOK, `"3"`)
	expect(send(http.MethodPatch, "*", `{"status":"active"}`), http.StatusOK, `"4"`)
	expect(send(http.MethodDelete, `"4"`, ""), http.StatusNoContent, "")
	expect(send(http.MethodPatch, `"4"`, `{"deleted_at":"","title":"Restored"}`), http.StatusPreconditionFailed, "")
	// A list matches any of its tags.
	expect(send(http.MethodPatch, `"2", "5"`, `{"deleted_at":"","title":"Restored"}`), http.StatusOK, `"7"`)

	var saved models.Story
	if err := db.First(&saved, story.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.Text != "Newsroom edit" || !saved.IsBreaking || saved.Status != models.StoryStatusActive || saved.Title != "Restored" {
		t.Fatalf("saved story = %+v", saved)
	}
}

// The total and the 404 stay right when the count and the lookup of the
// bulletin are skipped.
func TestGetBulletinStoriesIntegration_Pages(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	queries := 0
	if err := db.Callback().Query().Before("gorm:query").Register("test:count", func(*gorm.DB) { queries++ }); err != nil {
		t.Fatal(err)
	}
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	t.Cleanup(func() { tx.Rollback() })
	today := models.Date(time.Now())
	station := models.Station{Name: t.Name()}
	stories := []models.Story{
		{Title: "First", StartDate: today, EndDate: today},
		{Title: "Second", StartDate: today, EndDate: today},
		{Title: "Third", StartDate: today, EndDate: today},
	}
	for _, record := range []any{&station, &stories} {
		if err := tx.Create(record).Error; err != nil {
			t.Fatal(err)
		}
	}
	bulletins := []models.Bulletin{{StationID: station.ID, Filename: "three.wav"}, {StationID: station.ID, Filename: "none.wav"}}
	if err := tx.Create(&bulletins).Error; err != nil {
		t.Fatal(err)
	}
	repo := repository.NewBulletinRepository(tx)
	if err := repo.LinkStories(t.Context(), bulletins[0].ID, []int64{stories[0].ID, stories[1].ID, stories[2].ID}); err != nil {
		t.Fatal(err)
	}
	three, none := bulletins[0].ID, bulletins[1].ID
	h := NewHandlers(HandlersDeps{BulletinSvc: services.NewBulletinService(services.BulletinServiceDeps{BulletinRepo: repo})})
	router := gin.New()
	router.GET("/bulletins/:id/stories", h.GetBulletinStories)

	for _, test := range []struct {
		name       string
		bulletinID int64
		query      string
		status     int
		rows       int
		total      int64
		queries    int
	}{
		{name: "page not full", bulletinID: three, status: http.StatusOK, rows: 3, total: 3, queries: 1},
		{name: "full page", bulletinID: three, query: "?limit=3", status: http.StatusOK, rows: 3, total: 3, queries: 2},
		{name: "last page", bulletinID: three, query: "?limit=2&offset=2", status: http.StatusOK, rows: 1, total: 3, queries: 1},
		{name: "offset past the end", bulletinID: three, query: "?offset=3", status: http.StatusOK, total: 3, queries: 2},
		{name: "no stories", bulletinID: none, status: http.StatusOK, queries: 2},
		{name: "unknown bulletin", bulletinID: none + 1000, status: http.StatusNotFound, queries: 2},
		{name: "unknown bulletin with offset", bulletinID: none + 1000, query: "?offset=3", status: http.StatusNotFound, queries: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			queries = 0
			recorder := httptest.NewRecorder()
			path := "/bulletins/" + strconv.FormatInt(test.bulletinID, 10) + "/stories" + test.query
			router.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
			if recorder.Code != test.status || queries != test.queries {
				t.Fatalf("status = %d after %d queries, want %d after %d; body=%s", recorder.Code, queries, test.status, test.queries, recorder.Body)
			}
			if test.status != http.StatusOK {
				return
			}
			var page struct {
				Data  []models.BulletinStory `json:"data"`
				Total int64                  `json:"total"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
			if page.Data == nil || len(page.Data) != test.rows || page.Total != test.total {
				t.Fatalf("body = %s, want %d rows of %d", recorder.Body, test.rows, test.total)
			}
		})
	}
}
