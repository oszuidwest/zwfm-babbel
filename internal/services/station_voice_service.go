package services

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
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
	AssetRepo        *repository.AssetRepository
	Config           *config.Config
}

// assetFileLister lists the asset files of an owner.
type assetFileLister interface {
	Files(context.Context, models.AssetScope, int64) ([]string, error)
}

type stationVoiceRepository interface {
	Create(context.Context, *models.StationVoice) error
	GetByID(context.Context, int64) (*models.StationVoice, error)
	GetForUpdate(context.Context, int64) (*models.StationVoice, error)
	Update(context.Context, int64, *repository.StationVoiceUpdate) error
	IsCombinationTaken(context.Context, int64, int64, *int64) (bool, error)
	Delete(context.Context, int64) error
	List(context.Context, *repository.ListQuery) (*repository.ListResult[models.StationVoice], error)
}

// StationVoiceService manages station-voice relationships.
type StationVoiceService struct {
	txManager        repository.TxManager
	stationVoiceRepo stationVoiceRepository
	stationRepo      *repository.StationRepository
	voiceRepo        *repository.VoiceRepository
	assetRepo        assetFileLister
	config           *config.Config
}

// NewStationVoiceService returns a station-voice service wired to deps.
func NewStationVoiceService(deps StationVoiceServiceDeps) *StationVoiceService {
	return &StationVoiceService{
		txManager:        deps.TxManager,
		stationVoiceRepo: deps.StationVoiceRepo,
		stationRepo:      deps.StationRepo,
		voiceRepo:        deps.VoiceRepo,
		assetRepo:        deps.AssetRepo,
		config:           deps.Config,
	}
}

// Create inserts stationVoice, which then carries its ID, after validating
// both parents and uniqueness in a single transaction.
func (s *StationVoiceService) Create(ctx context.Context, stationVoice *models.StationVoice) error {
	return inTransaction(ctx, s.txManager, "StationVoice", apperrors.OpCreate, func(txCtx context.Context) error {
		if err := requireReference(txCtx, s.stationRepo.Exists, "StationVoice", "station_id", stationVoice.StationID); err != nil {
			return err
		}
		if err := requireReference(txCtx, s.voiceRepo.Exists, "StationVoice", "voice_id", stationVoice.VoiceID); err != nil {
			return err
		}

		if err := s.checkUniquePair(txCtx, stationVoice.StationID, stationVoice.VoiceID, nil); err != nil {
			return err
		}

		if err := s.stationVoiceRepo.Create(txCtx, stationVoice); err != nil {
			if errors.Is(err, repository.ErrDuplicateKey) {
				return apperrors.Duplicate("StationVoice", "combination", "")
			}
			return apperrors.TranslateRepoError("StationVoice", apperrors.OpCreate, err)
		}

		return nil
	})
}

// Update applies relationship changes while preserving the uniqueness of the
// final station/voice pair.
func (s *StationVoiceService) Update(ctx context.Context, id int64, req *repository.StationVoiceUpdate) (*models.StationVoice, error) {
	err := s.txManager.WithTransaction(ctx, func(txCtx context.Context) error {
		current, err := s.stationVoiceRepo.GetForUpdate(txCtx, id)
		if err != nil {
			return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpQuery, err)
		}
		stationID := *cmp.Or(req.StationID, &current.StationID)
		voiceID := *cmp.Or(req.VoiceID, &current.VoiceID)
		if err := s.validatePair(txCtx, current, stationID, voiceID); err != nil {
			return err
		}
		if err := s.stationVoiceRepo.Update(txCtx, id, req); err != nil {
			return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpUpdate, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return s.GetByID(ctx, id)
}

// validatePair checks the final station/voice pair against the locked row.
func (s *StationVoiceService) validatePair(ctx context.Context, current *models.StationVoice, stationID, voiceID int64) error {
	if stationID == current.StationID && voiceID == current.VoiceID {
		return nil
	}
	if stationID != current.StationID {
		if err := requireReference(ctx, s.stationRepo.Exists, "StationVoice", "station_id", stationID); err != nil {
			return err
		}
	}
	if voiceID != current.VoiceID {
		if err := requireReference(ctx, s.voiceRepo.Exists, "StationVoice", "voice_id", voiceID); err != nil {
			return err
		}
	}
	return s.checkUniquePair(ctx, stationID, voiceID, &current.ID)
}

func (s *StationVoiceService) checkUniquePair(ctx context.Context, stationID, voiceID int64, excludeID *int64) error {
	taken, err := s.stationVoiceRepo.IsCombinationTaken(ctx, stationID, voiceID, excludeID)
	if err != nil {
		return apperrors.TranslateRepoError("StationVoice", apperrors.OpQuery, err)
	}
	if taken {
		return apperrors.Duplicate("StationVoice", "station_id/voice_id", fmt.Sprintf("%d/%d", stationID, voiceID))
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

// Delete removes a relationship. Its assets go with it, and their files are
// removed after the commit. The row lock makes a concurrent asset upload
// finish first or find the station-voice gone.
func (s *StationVoiceService) Delete(ctx context.Context, id int64) error {
	var assetFiles []string
	err := inTransaction(ctx, s.txManager, "StationVoice", apperrors.OpDelete, func(txCtx context.Context) error {
		if _, err := s.stationVoiceRepo.GetForUpdate(txCtx, id); err != nil {
			return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpQuery, err)
		}
		files, err := s.assetRepo.Files(txCtx, models.AssetScopeStationVoice, id)
		if err != nil {
			return err
		}
		assetFiles = files
		return s.stationVoiceRepo.Delete(txCtx, id)
	})
	if err != nil {
		return err
	}
	removeAssetFiles(s.config, assetFiles)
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
