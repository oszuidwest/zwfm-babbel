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
)

// A client that sends the ETag it read in If-Match cannot overwrite a change
// made since; a client without If-Match writes as before.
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
		StoryRepo:             repository.NewStoryRepository(db),
		VoiceRepo:             repository.NewVoiceRepository(db),
		PronunciationInjector: services.NewPronunciationInjector(repository.NewPronunciationRuleRepository(db)),
		TxManager:             repository.NewTxManager(db),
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

	read := send(http.MethodGet, "", "")
	expect(read, http.StatusOK, `"1"`)
	var body struct{ Revision int64 }
	if err := json.Unmarshal(read.Body.Bytes(), &body); err != nil || body.Revision != 1 {
		t.Fatalf("revision = %d (%v), want 1", body.Revision, err)
	}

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
	expect(send(http.MethodDelete, `"1"`, ""), http.StatusPreconditionFailed, "")
	expect(send(http.MethodGet, "", ""), http.StatusOK, `"2"`)

	// A write without If-Match, or with *, is unconditional as before.
	expect(send(http.MethodPut, "", `{"is_breaking":true}`), http.StatusOK, `"3"`)
	expect(send(http.MethodPatch, "*", `{"status":"active"}`), http.StatusOK, `"4"`)
	expect(send(http.MethodDelete, `"4"`, ""), http.StatusNoContent, "")
	expect(send(http.MethodPatch, `"4"`, `{"deleted_at":"","title":"Restored"}`), http.StatusPreconditionFailed, "")
	expect(send(http.MethodPatch, `"5"`, `{"deleted_at":"","title":"Restored"}`), http.StatusOK, `"7"`)

	var saved models.Story
	if err := db.First(&saved, story.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.Text != "Newsroom edit" || !saved.IsBreaking || saved.Status != models.StoryStatusActive || saved.Title != "Restored" {
		t.Fatalf("saved story = %+v", saved)
	}
}
