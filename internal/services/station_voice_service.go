package services

import (
	"context"
	"errors"
	"fmt"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
)

// StationVoiceServiceDeps groups the collaborators required to validate and
// mutate station-voice relationships.
type StationVoiceServiceDeps struct {
	AssetRepo        *repository.AssetRepository
	TxManager        repository.TxManager
	StationVoiceRepo *repository.StationVoiceRepository
	StationRepo      *repository.StationRepository
	VoiceRepo        *repository.VoiceRepository
}

// StationVoiceService manages station-voice relationships.
type StationVoiceService struct {
	assetRepo        *repository.AssetRepository
	txManager        repository.TxManager
	stationVoiceRepo *repository.StationVoiceRepository
	stationRepo      *repository.StationRepository
	voiceRepo        *repository.VoiceRepository
}

// NewStationVoiceService returns a station-voice service wired to deps.
func NewStationVoiceService(deps StationVoiceServiceDeps) *StationVoiceService {
	return &StationVoiceService{
		assetRepo:        deps.AssetRepo,
		txManager:        deps.TxManager,
		stationVoiceRepo: deps.StationVoiceRepo,
		stationRepo:      deps.StationRepo,
		voiceRepo:        deps.VoiceRepo,
	}
}

// Create inserts stationVoice, which then carries its ID, after validating
// both parents. The unique key refuses a second station-voice for the same
// pair.
func (s *StationVoiceService) Create(ctx context.Context, stationVoice *models.StationVoice) error {
	if err := requireStationVoiceParent(ctx, s.stationRepo.Exists, "station_id", stationVoice.StationID); err != nil {
		return err
	}
	if err := requireStationVoiceParent(ctx, s.voiceRepo.Exists, "voice_id", stationVoice.VoiceID); err != nil {
		return err
	}

	err := s.stationVoiceRepo.Create(ctx, stationVoice)
	if errors.Is(err, repository.ErrDuplicateKey) {
		return apperrors.DuplicateWithCause("StationVoice", "station_id/voice_id",
			fmt.Sprintf("%d/%d", stationVoice.StationID, stationVoice.VoiceID), err)
	}
	return apperrors.TranslateRepoError("StationVoice", apperrors.OpCreate, err)
}

// requireStationVoiceParent returns a 422 for field when the request body
// references an id that does not exist.
func requireStationVoiceParent(ctx context.Context, exists func(context.Context, int64) (bool, error), field string, id int64) error {
	ok, err := exists(ctx, id)
	if err != nil {
		return apperrors.TranslateRepoError("StationVoice", apperrors.OpQuery, err)
	}
	if !ok {
		return apperrors.Invalid(field, apperrors.CodeNotFound, fmt.Sprintf("no resource with id %d", id))
	}
	return nil
}

// GetByID loads a station-voice relationship and maps repository misses to a
// domain not-found error.
func (s *StationVoiceService) GetByID(ctx context.Context, id int64) (*models.StationVoice, error) {
	stationVoice, err := s.stationVoiceRepo.GetByID(ctx, id)
	if err != nil {
		return nil, apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpQuery, err)
	}

	return stationVoice, nil
}

// Delete removes a relationship and its slots named in slots, skipping gone
// ones, in one transaction. Any other asset makes the foreign key refuse it.
func (s *StationVoiceService) Delete(ctx context.Context, id int64, slots []string) error {
	if len(slots) == 0 {
		err := s.stationVoiceRepo.Delete(ctx, id)
		if errors.Is(err, repository.ErrForeignKeyViolation) {
			return apperrors.DependencyWithCause("StationVoice", "assets",
				"Delete its assets first, or name their slots in the assets query parameter", err)
		}
		return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpDelete, err)
	}
	return inTransaction(ctx, s.txManager, "StationVoice", apperrors.OpDelete, func(txCtx context.Context) error {
		const scope = models.AssetScopeStationVoice
		if err := s.assetRepo.LockOwner(txCtx, scope, id); err != nil {
			return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpQuery, err)
		}
		if err := s.assetRepo.Delete(txCtx, scope, id, slots...); err != nil && !errors.Is(err, repository.ErrNotFound) {
			return apperrors.TranslateRepoError("Asset", apperrors.OpDelete, err)
		}
		return s.Delete(txCtx, id, nil)
	})
}

// List retrieves a paginated list of station-voice relationships.
func (s *StationVoiceService) List(ctx context.Context, query *repository.ListQuery) (*repository.ListResult[models.StationVoice], error) {
	result, err := s.stationVoiceRepo.List(ctx, query)
	if err != nil {
		return nil, apperrors.TranslateRepoError("StationVoice", apperrors.OpQuery, err)
	}

	return result, nil
}
