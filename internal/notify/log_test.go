package notify

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
)

// Only a condition that meets its policy and its recovery reach the alert
// log; a full log moves to .1 first.
func TestAlertLogRecordsTransitions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), maxLogBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	svc := New(&config.NotificationConfig{LogPath: path})
	svc.now = func() time.Time { return time.Unix(0, 0) }
	threshold := Event{Key: "database", Summary: "Database down", RequiresThreshold: true}
	svc.Alert(t.Context(), threshold)
	svc.Resolve(t.Context(), threshold.Key, "Database recovered", "")
	credentials := Event{Key: "tts:credentials", Summary: "Credentials rejected"}
	svc.Alert(t.Context(), credentials)
	svc.Alert(t.Context(), credentials)
	svc.Resolve(t.Context(), credentials.Key, "TTS recovered", "")

	data, err := os.ReadFile(path) //nolint:gosec // Test temp file.
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"ts":"1970-01-01T00:00:00Z","type":"alert","key":"tts:credentials","summary":"Credentials rejected"}
{"ts":"1970-01-01T00:00:00Z","type":"resolved","key":"tts:credentials","summary":"TTS recovered"}
`
	if string(data) != want {
		t.Fatalf("alert log = %q, want %q", data, want)
	}
	if info, err := os.Stat(path + ".1"); err != nil || info.Size() != maxLogBytes {
		t.Fatalf("rotated file: %v, %v; want the full log moved to .1", info, err)
	}
}
