package notify

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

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
	threshold := Event{Key: "database", Summary: "Database down", RequiresThreshold: true}
	svc.Alert(t.Context(), threshold)
	svc.Resolve(t.Context(), threshold.Key, "Database recovered", "")
	svc.Alert(t.Context(), Event{Key: "tts:credentials", Summary: "ElevenLabs credentials are invalid or expired"})
	svc.Alert(t.Context(), Event{Key: "tts:credentials", Summary: "ElevenLabs credentials are invalid or expired"})
	svc.Resolve(t.Context(), "tts:credentials", "ElevenLabs TTS recovered", "")

	data, err := os.ReadFile(path) //nolint:gosec // Test temp file.
	if err != nil {
		t.Fatal(err)
	}
	var got []logRecord
	for line := range bytes.Lines(data) {
		var r logRecord
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		got = append(got, logRecord{Type: r.Type, Key: r.Key, Summary: r.Summary})
	}
	want := []logRecord{
		{Type: "alert", Key: "tts:credentials", Summary: "ElevenLabs credentials are invalid or expired"},
		{Type: "resolved", Key: "tts:credentials", Summary: "ElevenLabs TTS recovered"},
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("records = %+v, want %+v", got, want)
	}
	if info, err := os.Stat(path + ".1"); err != nil || info.Size() != maxLogBytes {
		t.Fatalf("rotated file: %v, %v; want the full log moved to .1", info, err)
	}
}
