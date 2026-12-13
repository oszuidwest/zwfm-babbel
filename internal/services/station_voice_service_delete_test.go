package services

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// deleteRepository holds one station-voice row, which only queries inside the
// transaction can lock and delete.
type deleteRepository struct {
	stationVoiceRepository
	row     *models.StationVoice
	deleted bool
	// segment, file and duration are what UpdatePart last recorded.
	segment  models.StationVoicePart
	file     string
	duration *float64
	updated  bool
}

func (r *deleteRepository) GetForUpdate(ctx context.Context, id int64) (*models.StationVoice, error) {
	if ctx.Value(jingleTxKey{}) == nil {
		return nil, errors.New("GetForUpdate ran outside the transaction")
	}
	if r.row == nil || r.row.ID != id {
		return nil, repository.ErrNotFound
	}
	row := *r.row
	return &row, nil
}

func (r *deleteRepository) Delete(ctx context.Context, id int64) error {
	if ctx.Value(jingleTxKey{}) == nil {
		return errors.New("Delete ran outside the transaction")
	}
	r.deleted = true
	return nil
}

func (r *deleteRepository) UpdatePart(ctx context.Context, _ int64, segment models.StationVoicePart, file string, duration *float64) error {
	if ctx.Value(jingleTxKey{}) == nil {
		return errors.New("UpdatePart ran outside the transaction")
	}
	r.segment, r.file, r.duration, r.updated = segment, file, duration, true
	return nil
}

func newDeleteTestService(t *testing.T, row *models.StationVoice) (*StationVoiceService, *deleteRepository, *jingleTxManager) {
	t.Helper()
	repo := &deleteRepository{row: row}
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
	service, repo, _ := newDeleteTestService(t, &models.StationVoice{ID: 3, StationID: 1, VoiceID: 2})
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
	service, repo, _ := newDeleteTestService(t, nil)

	err := service.Delete(t.Context(), 3)
	if _, ok := errors.AsType[*apperrors.NotFoundError](err); !ok || repo.deleted {
		t.Fatalf("Delete() = %v, deleted = %v; want not found and nothing deleted", err, repo.deleted)
	}
}

func TestStationVoiceService_DeleteCommitFailureIsDatabaseError(t *testing.T) {
	t.Parallel()
	service, _, txManager := newDeleteTestService(t, &models.StationVoice{ID: 3, StationID: 1, VoiceID: 2})
	cause := errors.New("connection refused")
	txManager.err = cause

	err := service.Delete(t.Context(), 3)
	dbErr, ok := errors.AsType[*apperrors.DatabaseError](err)
	if !ok || dbErr.Resource != "StationVoice" || dbErr.Operation != apperrors.OpDelete.String() || !errors.Is(err, cause) {
		t.Fatalf("Delete() = %v, want a StationVoice delete database error caused by %v", err, cause)
	}
}
