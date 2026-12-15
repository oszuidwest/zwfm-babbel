package services

import (
	"context"
	"errors"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
)

// fakeStationVoiceRepository holds one station-voice row, which only
// queries inside the transaction can lock and delete. A zero row is missing.
type fakeStationVoiceRepository struct {
	stationVoiceRepository
	row     models.StationVoice
	deleted bool
}

func (r *fakeStationVoiceRepository) GetForUpdate(ctx context.Context, id int64) (*models.StationVoice, error) {
	if ctx.Value(fakeTxKey{}) == nil {
		return nil, errors.New("GetForUpdate ran outside the transaction")
	}
	if r.row.ID != id {
		return nil, repository.ErrNotFound
	}
	row := r.row
	return &row, nil
}

func (r *fakeStationVoiceRepository) Delete(ctx context.Context, _ int64) error {
	if ctx.Value(fakeTxKey{}) == nil {
		return errors.New("Delete ran outside the transaction")
	}
	r.deleted = true
	return nil
}

type fakeTxKey struct{}

// fakeTxManager marks the transaction context. A non-nil err fails the
// commit after fn succeeds.
type fakeTxManager struct {
	err error
}

func (m *fakeTxManager) WithTransaction(ctx context.Context, fn func(context.Context) error) error {
	if err := fn(context.WithValue(ctx, fakeTxKey{}, true)); err != nil {
		return err
	}
	return m.err
}

func newDeleteTestService(t *testing.T, row models.StationVoice) (*StationVoiceService, *fakeStationVoiceRepository, *fakeTxManager) {
	t.Helper()
	repo := &fakeStationVoiceRepository{row: row}
	txManager := &fakeTxManager{}
	return &StationVoiceService{
		txManager:        txManager,
		stationVoiceRepo: repo,
		assetRepo:        noAssets{},
		config:           &config.Config{Audio: config.AudioConfig{ProcessedPath: t.TempDir()}},
	}, repo, txManager
}

// noAssets is an owner without assets.
type noAssets struct{}

func (noAssets) Files(context.Context, models.AssetScope, int64) ([]string, error) { return nil, nil }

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
