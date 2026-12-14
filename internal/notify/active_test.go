package notify

import (
	"slices"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
)

func activeKeys(svc *Service) []string {
	var keys []string
	for _, a := range svc.ActiveAlerts() {
		keys = append(keys, a.Key)
	}
	return keys
}

func TestActiveAlertsWithoutEmail(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	svc := New(&config.NotificationConfig{})
	svc.now = func() time.Time { return now }
	if svc.IsConfigured() {
		t.Fatal("service without Graph settings should not deliver e-mail")
	}
	threshold := Event{Key: "security:automation-key", Summary: "Repeated invalid radio automation keys", RequiresThreshold: true}

	svc.Alert(t.Context(), Event{Key: "storage:bulletin-output", Summary: "Bulletin output directory is unreadable"})
	svc.Alert(t.Context(), threshold)
	svc.Alert(t.Context(), threshold)
	if got := svc.ActiveAlerts(); !slices.Equal(got, []ActiveAlert{{Key: "storage:bulletin-output", Summary: "Bulletin output directory is unreadable"}}) {
		t.Fatalf("below threshold: active = %+v", got)
	}
	svc.Alert(t.Context(), threshold)

	// Pruning by another key's occurrence a day later keeps both.
	now = now.Add(24 * time.Hour)
	svc.Alert(t.Context(), Event{Key: "audio:loudnorm-parse", Summary: "FFmpeg loudnorm output could not be parsed"})
	if got, want := activeKeys(svc), []string{"audio:loudnorm-parse", "security:automation-key", "storage:bulletin-output"}; !slices.Equal(got, want) {
		t.Fatalf("active = %q, want %q", got, want)
	}

	svc.Resolve(t.Context(), "storage:bulletin-output", "Readable again", "")
	if got, want := activeKeys(svc), []string{"audio:loudnorm-parse", "security:automation-key"}; !slices.Equal(got, want) {
		t.Fatalf("after recovery: active = %q, want %q", got, want)
	}

	// Below the threshold of a new window an occurrence keeps the active
	// summary; meeting the threshold again takes the latest.
	old := threshold.Summary
	threshold.Summary = "Invalid radio automation keys again"
	for _, want := range []string{old, old, threshold.Summary} {
		svc.Alert(t.Context(), threshold)
		if got := svc.ActiveAlerts()[1].Summary; got != want {
			t.Fatalf("summary = %q, want %q", got, want)
		}
	}
}

func TestActiveAlertsBehindAnInFlightEmail(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	svc, recorder := newTestService(&now)
	defer svc.Close()
	gate := &gatedMailer{inner: recorder, started: make(chan struct{}, 4), release: make(chan struct{})}
	defer close(gate.release) // Runs before Close, which waits for the gated send.
	svc.mailer = gate
	event := Event{Key: "database:connection", Summary: "Database down"}

	svc.Alert(t.Context(), event)
	<-gate.started
	svc.Resolve(t.Context(), event.Key, "Database recovered", "")
	if got := activeKeys(svc); len(got) != 0 {
		t.Fatalf("with a queued recovery: active = %q, want none", got)
	}
	svc.Alert(t.Context(), event)
	if got := activeKeys(svc); !slices.Equal(got, []string{event.Key}) {
		t.Fatalf("after a re-occurrence: active = %q", got)
	}
}
