package services

import (
	"errors"
	"os"
	"testing"
	"testing/fstest"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
)

func newDeleteTestService(t *testing.T, row models.StationVoice) (*StationVoiceService, *jingleAudioRepository, *jingleTxManager) {
	t.Helper()
	repo := &jingleAudioRepository{row: row}
	txManager := &jingleTxManager{}
	return &StationVoiceService{
		txManager:        txManager,
		stationVoiceRepo: repo,
		config:           &config.Config{Audio: config.AudioConfig{ProcessedPath: t.TempDir()}},
	}, repo, txManager
}

// An upload whose commit failed leaves its file published while the row
// records none, so Delete removes every file of the pair and nothing else. A
// file that cannot be removed, here a non-empty directory, is left behind
// without stopping the delete or the removal of the other files.
func TestStationVoiceService_DeleteRemovesUnrecordedFiles(t *testing.T) {
	t.Parallel()
	service, repo, _ := newDeleteTestService(t, models.StationVoice{ID: 3, StationID: 1, VoiceID: 2})
	jingle, outro, other := models.PartJingle.Filename(1, 2), models.PartOutro.Filename(1, 2), models.PartJingle.Filename(4, 2)
	if err := os.CopyFS(service.config.Audio.ProcessedPath, fstest.MapFS{
		jingle + "/keep":                {},
		models.PartIntro.Filename(1, 2): {},
		outro + "/keep":                 {},
		other:                           {},
	}); err != nil {
		t.Fatal(err)
	}

	if err := service.Delete(t.Context(), 3); err != nil {
		t.Fatalf("Delete() = %v", err)
	}
	if !repo.deleted {
		t.Fatal("row was not deleted")
	}
	entries, err := os.ReadDir(service.config.Audio.ProcessedPath)
	if err != nil || len(entries) != 3 || entries[0].Name() != jingle || entries[1].Name() != outro || entries[2].Name() != other {
		t.Fatalf("processed directory = %v, %v; want only %s, %s and %s", entries, err, jingle, outro, other)
	}
}

func TestStationVoiceService_DeleteMissingRowIsNotFound(t *testing.T) {
	t.Parallel()
	service, repo, _ := newDeleteTestService(t, models.StationVoice{})

	err := service.Delete(t.Context(), 3)
	if _, ok := errors.AsType[*apperrors.NotFoundError](err); !ok || repo.deleted {
		t.Fatalf("Delete() = %v, deleted = %v; want not found and nothing deleted", err, repo.deleted)
	}
}

func TestStationVoiceService_DeleteCommitFailureIsDatabaseError(t *testing.T) {
	t.Parallel()
	service, _, txManager := newDeleteTestService(t, models.StationVoice{ID: 3, StationID: 1, VoiceID: 2})
	cause := errors.New("connection refused")
	txManager.err = cause

	err := service.Delete(t.Context(), 3)
	dbErr, ok := errors.AsType[*apperrors.DatabaseError](err)
	if !ok || dbErr.Resource != "StationVoice" || dbErr.Operation != apperrors.OpDelete.String() || !errors.Is(err, cause) {
		t.Fatalf("Delete() = %v, want a StationVoice delete database error caused by %v", err, cause)
	}
}
