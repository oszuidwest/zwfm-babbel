package audio

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

type alertRecorder struct {
	events   []notify.Event
	resolved []string
}

func (a *alertRecorder) Alert(_ context.Context, event notify.Event) {
	a.events = append(a.events, event)
}

func (a *alertRecorder) Resolve(_ context.Context, key, _, _ string) {
	a.resolved = append(a.resolved, key)
}

// A jingle the row does not record is missing even when its file is left
// behind: it mixes the messages only and alerts per station, so a readable
// jingle of another voice resolves the same alert.
func TestStationVoiceFilesAlertsAndResolvesPerStation(t *testing.T) {
	alerts := &alertRecorder{}
	service := NewService(&config.Config{Audio: config.AudioConfig{ProcessedPath: t.TempDir()}}, alerts)
	missingVoiceID, availableVoiceID := int64(9), int64(10)
	writeAudioStub(t, utils.StationVoicePath(service.config, 3, missingVoiceID, models.PartJingle), 1)

	bed, _, _ := service.stationVoiceFiles(t.Context(), 3, repository.BulletinMix{VoiceID: &missingVoiceID})
	if bed != "" || len(alerts.events) != 1 || alerts.events[0].Key != "bulletin:missing-jingle:station:3" ||
		!strings.Contains(alerts.events[0].Details, "no jingle recorded") || strings.Contains(alerts.events[0].Details, "no readable") {
		t.Fatalf("bed = %q, alerts = %+v", bed, alerts.events)
	}
	writeAudioStub(t, utils.StationVoicePath(service.config, 3, availableVoiceID, models.PartJingle), 1)
	alerts.resolved = nil
	service.stationVoiceFiles(t.Context(), 3, repository.BulletinMix{VoiceID: &availableVoiceID, JingleFile: "jingle.wav"})

	if len(alerts.resolved) == 0 || alerts.resolved[0] != alerts.events[0].Key {
		t.Fatalf("resolved = %v, want the station's jingle alert", alerts.resolved)
	}
}

func TestStationVoiceFilesAlertsWithoutVoice(t *testing.T) {
	alerts := &alertRecorder{}
	service := NewService(&config.Config{}, alerts)

	bed, intro, outro := service.stationVoiceFiles(t.Context(), 3, repository.BulletinMix{IntroFile: "intro.wav", OutroFile: "outro.wav"})
	if bed != "" || intro != "" || outro != "" {
		t.Fatalf("files = %q, %q, %q, want none without a voice", bed, intro, outro)
	}
	if len(alerts.events) != 1 || alerts.events[0].Key != "bulletin:missing-jingle:station:3" {
		t.Fatalf("events = %+v", alerts.events)
	}
}

func TestStationVoiceFilesRejectsNonRegularJingle(t *testing.T) {
	processedPath := t.TempDir()
	alerts := &alertRecorder{}
	service := NewService(&config.Config{Audio: config.AudioConfig{ProcessedPath: processedPath}}, alerts)
	voiceID := int64(10)
	jinglePath := filepath.Join(processedPath, "station_3_voice_10_jingle.wav")
	if err := os.Mkdir(jinglePath, 0o700); err != nil {
		t.Fatalf("create jingle directory: %v", err)
	}

	bed, _, _ := service.stationVoiceFiles(t.Context(), 3, repository.BulletinMix{VoiceID: &voiceID, JingleFile: "jingle.wav"})

	if bed != "" {
		t.Fatalf("bed = %q, want no jingle", bed)
	}
	if len(alerts.events) != 1 || alerts.events[0].Key != "bulletin:missing-jingle:station:3" {
		t.Fatalf("events = %+v", alerts.events)
	}
	if slices.Contains(alerts.resolved, alerts.events[0].Key) {
		t.Fatalf("resolved = %v, want the jingle alert kept", alerts.resolved)
	}
}
