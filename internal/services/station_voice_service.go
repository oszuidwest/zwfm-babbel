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
	TxManager        repository.TxManager
	StationVoiceRepo *repository.StationVoiceRepository
	StationRepo      *repository.StationRepository
	VoiceRepo        *repository.VoiceRepository
}

// StationVoiceService manages station-voice relationships.
type StationVoiceService struct {
	txManager        repository.TxManager
	stationVoiceRepo *repository.StationVoiceRepository
	stationRepo      *repository.StationRepository
	voiceRepo        *repository.VoiceRepository
}

// NewStationVoiceService returns a station-voice service wired to deps.
func NewStationVoiceService(deps StationVoiceServiceDeps) *StationVoiceService {
	return &StationVoiceService{
		txManager:        deps.TxManager,
		stationVoiceRepo: deps.StationVoiceRepo,
		stationRepo:      deps.StationRepo,
		voiceRepo:        deps.VoiceRepo,
	}
}

// Create inserts stationVoice, which then carries its ID, after validating
// both parents in a single transaction. The unique key refuses a second
// station-voice for the same pair.
func (s *StationVoiceService) Create(ctx context.Context, stationVoice *models.StationVoice) error {
	return inTransaction(ctx, s.txManager, "StationVoice", apperrors.OpCreate, func(txCtx context.Context) error {
		if err := requireReference(txCtx, s.stationRepo.Exists, "StationVoice", "station_id", stationVoice.StationID); err != nil {
			return err
		}
		if err := requireReference(txCtx, s.voiceRepo.Exists, "StationVoice", "voice_id", stationVoice.VoiceID); err != nil {
			return err
		}

		if err := s.stationVoiceRepo.Create(txCtx, stationVoice); err != nil {
			if errors.Is(err, repository.ErrDuplicateKey) {
				return apperrors.DuplicateWithCause("StationVoice", "station_id/voice_id",
					fmt.Sprintf("%d/%d", stationVoice.StationID, stationVoice.VoiceID), err)
			}
			return apperrors.TranslateRepoError("StationVoice", apperrors.OpCreate, err)
		}

		return nil
	})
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

// Delete removes a relationship. While it has assets, the foreign key
// refuses, so an unlink never takes audio its caller did not remove.
func (s *StationVoiceService) Delete(ctx context.Context, id int64) error {
	if err := s.stationVoiceRepo.Delete(ctx, id); err != nil {
		return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpDelete, err)
	}
	return nil
}

// List retrieves a paginated list of station-voice relationships.
func (s *StationVoiceService) List(ctx context.Context, query *repository.ListQuery) (*repository.ListResult[models.StationVoice], error) {
	result, err := s.stationVoiceRepo.List(ctx, query)
	if err != nil {
		return nil, apperrors.TranslateRepoError("StationVoice", apperrors.OpQuery, err)
	}

	return result, nil
}
