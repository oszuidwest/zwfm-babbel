package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
)

// audioPathRepository returns a fixed audio lookup result.
type audioPathRepository struct {
	path string
	err  error
}

func (r audioPathRepository) GetFilePath(context.Context, string, int64) (string, error) {
	return r.path, r.err
}

// A failed record lookup and a failed stat of the audio file each log one
// Error record. Only the lookup counts toward the database alert, and a
// lookup that hits the request deadline returns 504 like other routes.
func TestServeAudioLogsServerFailures(t *testing.T) {
	processed := t.TempDir()
	// A path below a regular file makes stat fail with ENOTDIR, which is not
	// a missing file and also fails when the tests run as root.
	if err := os.WriteFile(filepath.Join(processed, "story.wav"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		repo       audioPathRepository
		wantStatus int
		wantField  string
		wantCause  string
		wantAlerts int
	}{
		{
			name:       "record lookup fails",
			repo:       audioPathRepository{err: errors.New("connection lost")},
			wantStatus: http.StatusInternalServerError,
			wantField:  "cause",
			wantCause:  "connection lost",
			wantAlerts: 1,
		},
		{
			name:       "record lookup times out",
			repo:       audioPathRepository{err: context.DeadlineExceeded},
			wantStatus: http.StatusGatewayTimeout,
			wantField:  "msg",
			wantCause:  "Request timeout",
			wantAlerts: 1,
		},
		{
			name:       "file cannot be accessed",
			repo:       audioPathRepository{path: "story.wav/1.wav"},
			wantStatus: http.StatusInternalServerError,
			wantField:  "error",
			wantCause:  syscall.ENOTDIR.Error(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := testutil.CaptureLogs(t, slog.LevelDebug)
			alerts := &automationAlertRecorder{}
			h := &Handlers{audioRepo: tt.repo, config: &config.Config{Audio: config.AudioConfig{ProcessedPath: processed}}}
			router := gin.New()
			router.GET("/stories/:id/audio", func(c *gin.Context) {
				c.Set(alertContextKey, alerts)
				h.ServeAudio(c, AudioConfig{TableName: "stories", FilePrefix: "story"})
			})
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stories/1/audio", nil))

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			// Unmarshal rejects an empty buffer and a second record.
			var record map[string]any
			if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record["level"] != "ERROR" {
				t.Fatalf("logs = %s, want one ERROR record", logs)
			}
			if cause, _ := record[tt.wantField].(string); !strings.Contains(cause, tt.wantCause) {
				t.Fatalf("record = %v, want %s containing %q", record, tt.wantField, tt.wantCause)
			}
			if len(alerts.events) != tt.wantAlerts {
				t.Fatalf("alerts = %d, want %d", len(alerts.events), tt.wantAlerts)
			}
			if tt.wantAlerts > 0 && alerts.events[0].Key != "database:request:GET /stories/:id/audio" {
				t.Fatalf("alert key = %q, want the route's database alert", alerts.events[0].Key)
			}
		})
	}
}

// A row that names a file missing on disk returns 404 and logs one Warn
// record with the resource, id and path. It sends no alert.
func TestServeAudio_MissingFileLogsWarning(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelDebug)
	dir := t.TempDir()
	h := NewHandlers(HandlersDeps{
		AudioRepo: audioPathRepository{path: "story_7.wav"},
		Config:    &config.Config{Audio: config.AudioConfig{ProcessedPath: dir}},
	})
	c, recorder := newProblemContext(t)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/stories/7/audio", nil)
	c.Params = gin.Params{{Key: "id", Value: "7"}}
	alerts := &automationAlertRecorder{}
	c.Set(alertContextKey, alerts)

	h.ServeAudio(c, AudioConfig{TableName: "stories", FilePrefix: "story"})

	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNotFound)
	}
	// Unmarshal rejects an empty buffer and a second record.
	var record map[string]any
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record["level"] != "WARN" {
		t.Fatalf("logs = %s, want one WARN record", logs)
	}
	wantPath := filepath.Join(dir, "story_7.wav")
	if record["resource"] != "stories" || record["id"] != float64(7) || record["path"] != wantPath {
		t.Fatalf("record = %v, want resource stories, id 7 and path %s", record, wantPath)
	}
	if len(alerts.events) != 0 {
		t.Fatalf("alerts = %d, want 0", len(alerts.events))
	}
}

// A directory opens and stats fine but cannot be served as audio.
func TestServeAudio_DirectoryReturnsProblem(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "story.wav"), 0o700); err != nil {
		t.Fatal(err)
	}
	logs := testutil.CaptureLogs(t, slog.LevelDebug)
	h := &Handlers{audioRepo: audioPathRepository{path: "story.wav"}, config: &config.Config{Audio: config.AudioConfig{ProcessedPath: dir}}}
	c, recorder := newProblemContext(t)
	c.Params = gin.Params{{Key: "id", Value: "7"}}
	h.ServeAudio(c, AudioConfig{TableName: "stories", FilePrefix: "story"})
	if recorder.Code != http.StatusInternalServerError || recorder.Header().Get("Content-Disposition") != "" {
		t.Fatalf("status = %d, headers = %v", recorder.Code, recorder.Header())
	}
	decodeProblem(t, recorder)
	var record map[string]any
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record["level"] != "ERROR" || record["path"] != filepath.Join(dir, "story.wav") {
		t.Fatalf("logs = %s; want one ERROR naming the path", logs)
	}
}

func TestServeAudio_UnreadableFileReturnsProblem(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "unreadable.wav")
	if err := os.WriteFile(path, []byte("audio"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	// Privileged test users can bypass permissions; the ENOTDIR test above
	// still exercises the same server-failure path in those environments.
	if file, err := os.Open(path); err == nil { //nolint:gosec // Test-owned path in t.TempDir.
		_ = file.Close()
		t.Skip("test user can read files without mode permissions")
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	logs := testutil.CaptureLogs(t, slog.LevelDebug)
	h := &Handlers{audioRepo: audioPathRepository{path: "unreadable.wav"}, config: &config.Config{Audio: config.AudioConfig{ProcessedPath: dir}}}
	c, recorder := newProblemContext(t)
	c.Params = gin.Params{{Key: "id", Value: "7"}}
	h.ServeAudio(c, AudioConfig{TableName: "stories", FilePrefix: "story"})
	if recorder.Code != http.StatusInternalServerError || recorder.Header().Get("Content-Disposition") != "" {
		t.Fatalf("status = %d, headers = %v", recorder.Code, recorder.Header())
	}
	decodeProblem(t, recorder)
	var record map[string]any
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record["level"] != "ERROR" ||
		record["path"] != path || !strings.Contains(fmt.Sprint(record["error"]), "permission denied") {
		t.Fatalf("logs = %s; want one ERROR with path and cause", logs)
	}
}

func TestServeAudio_OpenedFileSupportsRanges(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "story.wav"), []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &Handlers{audioRepo: audioPathRepository{path: "story.wav"}, config: &config.Config{Audio: config.AudioConfig{ProcessedPath: dir}}}
	c, recorder := newProblemContext(t)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stories/7/audio", nil)
	c.Params = gin.Params{{Key: "id", Value: "7"}}
	c.Request.Header.Set("Range", "bytes=2-4")
	h.ServeAudio(c, AudioConfig{TableName: "stories", FilePrefix: "story"})
	if recorder.Code != http.StatusPartialContent || recorder.Body.String() != "234" ||
		recorder.Header().Get("Content-Type") != "audio/wav" || recorder.Header().Get("Content-Range") != "bytes 2-4/10" {
		t.Fatalf("status = %d, headers = %v, body = %s", recorder.Code, recorder.Header(), recorder.Body)
	}
}

// ServeContent decides the status, because it checks the request conditions
// before the range. Its 416 becomes Problem Details with the headers that were
// set before serving.
func TestServeAudio_RangeResponses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "story.wav")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &Handlers{audioRepo: audioPathRepository{path: "story.wav"}, config: &config.Config{Audio: config.AudioConfig{ProcessedPath: dir}}}

	tests := []struct {
		name       string
		headers    map[string]string
		wantStatus int
	}{
		{name: "malformed", headers: map[string]string{"Range": "bytes=x"}, wantStatus: http.StatusRequestedRangeNotSatisfiable},
		{name: "not modified before range", headers: map[string]string{"Range": "bytes=x", "If-None-Match": "*"}, wantStatus: http.StatusNotModified},
		{name: "precondition failed before range", headers: map[string]string{"Range": "bytes=x", "If-Match": `"other"`}, wantStatus: http.StatusPreconditionFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, recorder := newProblemContext(t)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stories/7/audio", nil)
			c.Params = gin.Params{{Key: "id", Value: "7"}}
			for name, value := range tt.headers {
				c.Request.Header.Set(name, value)
			}
			c.Header("Cache-Control", "no-store")
			h.ServeAudio(c, AudioConfig{TableName: "stories", FilePrefix: "story"})
			c.Writer.WriteHeaderNow()
			if recorder.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, tt.wantStatus)
			}
			if tt.wantStatus != http.StatusRequestedRangeNotSatisfiable {
				if recorder.Body.Len() != 0 {
					t.Fatalf("body = %q, want empty", recorder.Body)
				}
				return
			}
			decodeProblem(t, recorder)
			header := recorder.Header()
			if header.Get("Content-Range") != "bytes */10" || header.Get("Cache-Control") != "no-store" || header.Get("Content-Disposition") != "" {
				t.Fatalf("headers = %v", header)
			}
		})
	}
}
