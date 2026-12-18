package handlers

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestUpdateStoryStatusRejectsInvalidRequestsBeforeCallingService(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		body  string
		field string
		code  string
	}{
		{name: "empty", body: `{}`, field: "request", code: "empty_update"},
		{name: "null status", body: `{"status":null}`, field: "request", code: "empty_update"},
		{name: "fields without restore", body: `{"status":"active","weekdays":0}`, field: "request", code: "unsupported"},
		{name: "delete with fields", body: `{"deleted_at":"now","is_breaking":false}`, field: "request", code: "unsupported"},
		{name: "invalid status", body: `{"deleted_at":"","status":"invalid"}`, field: "status", code: "invalid_choice"},
		{name: "invalid weekdays", body: `{"deleted_at":"","weekdays":128}`, field: "weekdays", code: "out_of_range"},
		{name: "blank normalized title", body: `{"deleted_at":"","title":"&#32;"}`, field: "title", code: "blank"},
		{name: "delete event without restore", body: `{"status":"active","delete_event_id":1}`, field: "delete_event_id", code: "unsupported"},
		{name: "delete event with delete", body: `{"deleted_at":"now","delete_event_id":1}`, field: "delete_event_id", code: "unsupported"},
		{name: "null delete event", body: `{"deleted_at":"","delete_event_id":null}`, field: "delete_event_id", code: "out_of_range"},
		{name: "zero delete event", body: `{"deleted_at":"","delete_event_id":0}`, field: "delete_event_id", code: "out_of_range"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/api/v1/stories/1", strings.NewReader(tt.body))
			c.Params = gin.Params{{Key: "id", Value: "1"}}

			(&Handlers{}).UpdateStoryStatus(c)

			if recorder.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422; body=%s", recorder.Code, recorder.Body.String())
			}
			assertFieldError(t, recorder, tt.field, tt.code)
		})
	}
}

func TestGenerateStoryTTSRejectsInvalidForceBeforeCallingService(t *testing.T) {
	t.Parallel()

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/stories/1/tts?force=yes", nil)
	c.Params = gin.Params{{Key: "id", Value: "1"}}

	(&Handlers{ttsEnabled: true}).GenerateStoryTTS(c)

	if recorder.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body=%s", recorder.Code, recorder.Body.String())
	}
	assertFieldError(t, recorder, "force", "invalid_format")
}

func TestStoryIfMatch(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		headers []string
		want    []string
	}{
		{name: "absent"},
		{name: "any", headers: []string{" * "}},
		{name: "tag", headers: []string{`"3"`}, want: []string{`"3"`}},
		{name: "list over lines", headers: []string{` "3" ,W/"5"`, `""`}, want: []string{`"3"`, `W/"5"`, `""`}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/v1/stories/1", nil)
			for _, header := range tt.headers {
				c.Request.Header.Add("If-Match", header)
			}

			if got, ok := storyIfMatch(c); !ok || !slices.Equal(got, tt.want) {
				t.Fatalf("storyIfMatch() = %q, %v; want %q", got, ok, tt.want)
			}
		})
	}
}

func TestStoryIfMatchRejectsMalformedHeader(t *testing.T) {
	t.Parallel()

	for _, header := range []string{``, ` , `, `"`, `"3", 4`, `3`, `"3`, `"3"x`, `"x"y"`, `*, "3"`, `w/"3"`} {
		t.Run(header, func(t *testing.T) {
			t.Parallel()
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/v1/stories/1", nil)
			c.Request.Header.Set("If-Match", header)

			if _, ok := storyIfMatch(c); ok || recorder.Code != http.StatusUnprocessableEntity {
				t.Fatalf("storyIfMatch() ok = %v, status = %d; want a 422", ok, recorder.Code)
			}
			assertFieldError(t, recorder, "If-Match", "invalid_format")
		})
	}
}
