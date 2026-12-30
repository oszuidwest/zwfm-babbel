package services

import (
	"context"
	"errors"
	"fmt"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
)

// StationService enforces station invariants and delegates persistence to the
// repository layer.
type StationService struct {
	repo      *repository.StationRepository
	assetRepo *repository.AssetRepository
}

// NewStationService returns a station service backed by repo, which checks
// formats against the assets in assetRepo.
func NewStationService(repo *repository.StationRepository, assetRepo *repository.AssetRepository) *StationService {
	return &StationService{repo: repo, assetRepo: assetRepo}
}

// Create persists a station. The unique name key rejects duplicate names.
func (s *StationService) Create(ctx context.Context, name string) (*models.Station, error) {
	station, err := s.repo.Create(ctx, name)
	if errors.Is(err, repository.ErrDuplicateKey) {
		return nil, apperrors.DuplicateWithCause("Station", "name", name, err)
	}
	if err != nil {
		return nil, apperrors.TranslateRepoError("Station", apperrors.OpCreate, err)
	}

	return station, nil
}

// Update renames a station. The unique name key rejects a name another
// station has.
func (s *StationService) Update(ctx context.Context, id int64, name string) (*models.Station, error) {
	err := s.repo.Rename(ctx, id, name)
	if errors.Is(err, repository.ErrDuplicateKey) {
		return nil, apperrors.DuplicateWithCause("Station", "name", name, err)
	}
	if err != nil {
		return nil, apperrors.TranslateRepoError("Station", apperrors.OpUpdate, err)
	}

	return s.GetByID(ctx, id)
}

// Exists reports whether a station with the given ID exists.
func (s *StationService) Exists(ctx context.Context, id int64) (bool, error) {
	exists, err := s.repo.Exists(ctx, id)
	if err != nil {
		return false, apperrors.TranslateRepoError("Station", apperrors.OpQuery, err)
	}
	return exists, nil
}

// Delete removes a station. The foreign keys from station_voices, bulletins and
// station_assets refuse it while any still references the station.
func (s *StationService) Delete(ctx context.Context, id int64) error {
	err := s.repo.Delete(ctx, id)
	if errors.Is(err, repository.ErrForeignKeyViolation) {
		return apperrors.DependencyWithCause("Station", "assets, bulletins or station_voices",
			"A station with bulletins cannot be deleted. Without bulletins, delete its assets and station-voices first", err)
	}
	return apperrors.TranslateRepoErrorWithID("Station", id, apperrors.OpDelete, err)
}

// GetByID retrieves a station by ID.
func (s *StationService) GetByID(ctx context.Context, id int64) (*models.Station, error) {
	station, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Station", apperrors.OpQuery, err)
	}

	return station, nil
}

// List returns a paginated list of stations.
func (s *StationService) List(ctx context.Context, query *repository.ListQuery) (*repository.ListResult[models.Station], error) {
	result, err := s.repo.List(ctx, query)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Station", apperrors.OpQuery, err)
	}

	return result, nil
}

// GetFormat returns a station's format, nil until one is set.
func (s *StationService) GetFormat(ctx context.Context, id int64) (*models.Format, error) {
	station, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	return station.Format, nil
}

// SetFormat validates and stores a station's format whole. Required assets
// must exist on the station, and required station-voice slots on every
// station-voice a bulletin for it can select.
func (s *StationService) SetFormat(ctx context.Context, id int64, format *models.Format) error {
	exists, err := s.Exists(ctx, id)
	if err != nil {
		return err
	}
	if !exists {
		return apperrors.NotFoundWithID("Station", id)
	}
	if issues := validateFormat(format); len(issues) > 0 {
		return &apperrors.ValidationError{Errors: issues}
	}
	station, voices, err := s.assetRepo.FormatAssets(ctx, id)
	if err != nil {
		return apperrors.TranslateRepoError("Station", apperrors.OpQuery, err)
	}
	if issues := checkFormatAssets(format, station, voices); len(issues) > 0 {
		return &apperrors.ValidationError{Errors: issues}
	}
	err = s.repo.SetFormat(ctx, id, format)
	return apperrors.TranslateRepoErrorWithID("Station", id, apperrors.OpUpdate, err)
}

// checkFormatAssets checks the format's asset references against the stored
// asset kind by slot: a required reference must exist, and any stored asset
// must be of the kind the reference plays.
func checkFormatAssets(
	format *models.Format, station map[string]*models.Asset, voices []repository.StationVoiceSlots,
) []apperrors.FieldError {
	var issues []apperrors.FieldError
	check := func(field string, scope models.AssetScope, slot string, kind models.AssetKind, required bool) {
		owners := []repository.StationVoiceSlots{{VoiceName: "", Assets: station}}
		if scope == models.AssetScopeStationVoice {
			owners = voices
		}
		for _, owner := range owners {
			name := "the station"
			if scope == models.AssetScopeStationVoice {
				name = fmt.Sprintf("station-voice %q", owner.VoiceName)
			}
			got, ok := owner.Assets[slot]
			switch {
			case !ok && required:
				issues = append(issues, apperrors.FieldError{Field: field, Code: apperrors.CodeNotFound,
					Message: fmt.Sprintf("%s has no %q asset", name, slot)})
			case ok && got.Kind != kind:
				issues = append(issues, apperrors.FieldError{Field: field, Code: apperrors.CodeInvalidChoice,
					Message: fmt.Sprintf("%s has %s audio in %q, this reference plays %s", name, got.Kind, slot, kind)})
			}
		}
	}
	for i, e := range format.Elements {
		if e.Type == models.ElementVoice || e.Type == models.ElementSound {
			check(fmt.Sprintf("elements[%d].slot", i), e.Scope, e.Slot, e.AssetKind(), e.IsRequired())
		}
	}
	if b := format.Bed; b != nil {
		check("bed.slot", b.Scope, b.Slot, models.AssetSound, b.IsRequired())
	}
	return issues
}
