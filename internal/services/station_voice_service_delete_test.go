package services

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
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
// records none, so Delete removes every file of the pair and nothing else.
func TestStationVoiceService_DeleteRemovesUnrecordedFiles(t *testing.T) {
	t.Parallel()
	service, repo, _ := newDeleteTestService(t, models.StationVoice{ID: 3, StationID: 1, VoiceID: 2})
	for _, path := range []string{
		utils.StationVoicePath(service.config, 1, 2, models.PartJingle),
		utils.StationVoicePath(service.config, 1, 2, models.PartIntro),
		utils.StationVoicePath(service.config, 1, 2, models.PartOutro),
		utils.StationVoicePath(service.config, 4, 2, models.PartJingle),
	} {
		// #nosec G703 - storage root and numeric IDs are controlled by the test.
		if err := os.WriteFile(path, []byte("audio"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := service.Delete(t.Context(), 3); err != nil {
		t.Fatalf("Delete() = %v", err)
	}
	if !repo.deleted {
		t.Fatal("row was not deleted")
	}
	entries, err := os.ReadDir(service.config.Audio.ProcessedPath)
	if err != nil || len(entries) != 1 || entries[0].Name() != models.PartJingle.Filename(4, 2) {
		t.Fatalf("processed directory = %v, %v; want only the other station's jingle", entries, err)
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

// A file that cannot be removed is left behind without stopping the delete
// or the removal of the other files.
func TestStationVoiceService_DeleteLeavesFileThatCannotBeRemoved(t *testing.T) {
	t.Parallel()
	service, _, _ := newDeleteTestService(t, models.StationVoice{ID: 3, StationID: 1, VoiceID: 2})
	// A non-empty directory under the jingle's name cannot be removed.
	jingle := utils.StationVoicePath(service.config, 1, 2, models.PartJingle)
	if err := os.MkdirAll(filepath.Join(jingle, "keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	// #nosec G703 - storage root and numeric IDs are controlled by the test.
	if err := os.WriteFile(utils.StationVoicePath(service.config, 1, 2, models.PartOutro), []byte("audio"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := service.Delete(t.Context(), 3); err != nil {
		t.Fatalf("Delete() = %v", err)
	}
	entries, err := os.ReadDir(service.config.Audio.ProcessedPath)
	if err != nil || len(entries) != 1 || entries[0].Name() != models.PartJingle.Filename(1, 2) {
		t.Fatalf("processed directory = %v, %v; want only the jingle", entries, err)
	}
}
