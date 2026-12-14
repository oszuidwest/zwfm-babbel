package services

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// Cancelling an upload after its rename must not roll back the row behind
// the live jingle. Conversion still uses the cancellable request context.
func TestStationVoiceService_JingleCommitsAfterRequestCancel(t *testing.T) {
	t.Parallel()
	service, stationVoice := newJingleTestService(t, &jingleAudioRepository{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	service.txManager = cancelAfterPublish{TxManager: &jingleTxManager{}, t: t,
		finalPath: utils.StationVoicePath(service.config, stationVoice.StationID, stationVoice.VoiceID, models.PartJingle), cancel: cancel}
	input := lavfiFixture(t, service.config.Audio.FFmpegPath, "sine=frequency=880:duration=1")
	if err := service.ProcessPart(ctx, stationVoice, models.PartJingle, input); err != nil {
		t.Fatalf("ProcessPart(jingle) = %v, want success after the request was cancelled", err)
	}
	if ctx.Err() == nil {
		t.Fatal("request was not cancelled during publication")
	}
}

// A commit failure after the rename must log the live file immediately; a
// timeout's handler response otherwise omits the cause.
func TestStationVoiceService_JingleCommitFailureReportsLiveFile(t *testing.T) {
	cause := context.DeadlineExceeded
	service, stationVoice := newJingleTestService(t, &jingleAudioRepository{})
	service.txManager = &jingleTxManager{err: cause}
	logs := testutil.CaptureLogs(t, slog.LevelInfo)
	path := utils.StationVoicePath(service.config, stationVoice.StationID, stationVoice.VoiceID, models.PartJingle)
	input := lavfiFixture(t, service.config.Audio.FFmpegPath, "sine=frequency=880:duration=1")
	if err := service.ProcessPart(t.Context(), stationVoice, models.PartJingle, input); !errors.Is(err, cause) {
		t.Fatalf("ProcessPart(jingle) = %v, want %v", err, cause)
	}
	assertJinglePublicationLog(t, logs, stationVoice.ID, path, cause)
}

// assertJinglePublicationLog requires one Error record with all incident fields.
func assertJinglePublicationLog(t *testing.T, logs *bytes.Buffer, id int64, path string, cause error) {
	t.Helper()
	for line := range bytes.Lines(logs.Bytes()) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if record["level"] == "ERROR" && record["path"] == path && record["station_voice_id"] == float64(id) &&
			strings.Contains(fmt.Sprint(record["error"]), cause.Error()) {
			return
		}
	}
	t.Fatalf("logs = %s, want an Error record naming the row, path and cause", logs)
}
