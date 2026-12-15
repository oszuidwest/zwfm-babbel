package services

import (
	"context"
	"fmt"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
)

// StationService enforces station invariants before delegating persistence to
// the repository layer.
type StationService struct {
	repo      *repository.StationRepository
	assetRepo *repository.AssetRepository
}

// NewStationService returns a station service backed by repo, which checks
// formats against the assets in assetRepo.
func NewStationService(repo *repository.StationRepository, assetRepo *repository.AssetRepository) *StationService {
	return &StationService{repo: repo, assetRepo: assetRepo}
}

// UpdateStationRequest carries PATCH-style station fields.
// Nil pointers leave the corresponding field unchanged.
type UpdateStationRequest struct {
	Name         *string  `json:"name"`
	PauseSeconds *float64 `json:"pause_seconds"`
}

// Create persists a station after rejecting duplicate names. A format is
// optional; it is checked as on PUT, against a station without assets.
func (s *StationService) Create(
	ctx context.Context, name string, pauseSeconds float64, format *models.Format,
) (*models.Station, error) {
	if format != nil {
		if err := checkFormat(format, "format.", nil, nil); err != nil {
			return nil, err
		}
	}

	taken, err := s.repo.IsNameTaken(ctx, name, nil)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Station", apperrors.OpQuery, err)
	}
	if taken {
		return nil, apperrors.Duplicate("Station", "name", name)
	}

	station, err := s.repo.Create(ctx, name, pauseSeconds, format)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Station", apperrors.OpCreate, err)
	}

	return station, nil
}

// Update applies station changes after checking that any new name is still
// unique outside the current row.
func (s *StationService) Update(ctx context.Context, id int64, req *UpdateStationRequest) (*models.Station, error) {
	if req.Name != nil {
		taken, err := s.repo.IsNameTaken(ctx, *req.Name, &id)
		if err != nil {
			return nil, apperrors.TranslateRepoError("Station", apperrors.OpQuery, err)
		}
		if taken {
			return nil, apperrors.Duplicate("Station", "name", *req.Name)
		}
	}

	updates := &repository.StationUpdate{
		Name:         req.Name,
		PauseSeconds: req.PauseSeconds,
	}

	if err := s.repo.Update(ctx, id, updates); err != nil {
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

// Delete removes a station only when no station-voice relationships depend on
// it. Its assets go with it; the cleanup sweeps their files.
func (s *StationService) Delete(ctx context.Context, id int64) error {
	if err := requireExists(ctx, s.repo.Exists, "Station", id); err != nil {
		return err
	}

	hasDeps, err := s.repo.HasDependencies(ctx, id)
	if err != nil {
		return apperrors.TranslateRepoError("Station", apperrors.OpQuery, err)
	}
	if hasDeps {
		return apperrors.Dependency("Station", "station_voices")
	}

	if err := s.repo.Delete(ctx, id); err != nil {
		return apperrors.TranslateRepoError("Station", apperrors.OpDelete, err)
	}

	return nil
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

// StationFormat is a station's format with the revision that counts its
// writes; Format is nil until one is set.
type StationFormat struct {
	Revision int            `json:"revision"`
	Format   *models.Format `json:"format"`
}

// GetFormat returns a station's format and revision.
func (s *StationService) GetFormat(ctx context.Context, id int64) (*StationFormat, error) {
	station, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	return &StationFormat{Revision: station.FormatRevision, Format: station.Format}, nil
}

// SetFormat validates and stores a station's format whole. Required assets
// must exist on the station, and required station-voice slots on every
// station-voice a bulletin for it can select.
func (s *StationService) SetFormat(ctx context.Context, id int64, format *models.Format) (*StationFormat, error) {
	if err := requireExists(ctx, s.repo.Exists, "Station", id); err != nil {
		return nil, err
	}
	station, voices, err := s.assetRepo.FormatAssets(ctx, id)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Station", apperrors.OpQuery, err)
	}
	if err := checkFormat(format, "", station, voices); err != nil {
		return nil, err
	}
	revision, err := s.repo.SetFormat(ctx, id, format)
	if err != nil {
		return nil, apperrors.TranslateRepoErrorWithID("Station", id, apperrors.OpUpdate, err)
	}
	return &StationFormat{Revision: revision, Format: format}, nil
}

// checkFormatAssets checks the format's asset references against the stored
// asset kind by slot: a required reference must exist, and any stored asset
// must be of the kind the reference plays.
func checkFormatAssets(
	format *models.Format, prefix string, station map[string]models.AssetKind, voices []repository.StationVoiceSlots,
) []models.FieldIssue {
	var issues []models.FieldIssue
	check := func(field string, scope models.AssetScope, slot string, kind models.AssetKind, required bool) {
		owners := []repository.StationVoiceSlots{{VoiceName: "", Kinds: station}}
		if scope == models.AssetScopeStationVoice {
			owners = voices
		}
		for _, owner := range owners {
			name := "the station"
			if scope == models.AssetScopeStationVoice {
				name = fmt.Sprintf("station-voice %q", owner.VoiceName)
			}
			got, ok := owner.Kinds[slot]
			switch {
			case !ok && required:
				issues = append(issues, models.FieldIssue{Field: prefix + field, Code: apperrors.CodeNotFound,
					Message: fmt.Sprintf("%s has no %q asset", name, slot)})
			case ok && got != kind:
				issues = append(issues, models.FieldIssue{Field: prefix + field, Code: apperrors.CodeInvalidChoice,
					Message: fmt.Sprintf("%s has %s audio in %q, this reference plays %s", name, got, slot, kind)})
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

// checkFormat validates a format, then its asset references, and returns
// the issues as one validation error.
func checkFormat(
	format *models.Format, prefix string, station map[string]models.AssetKind, voices []repository.StationVoiceSlots,
) error {
	issues := format.Validate(prefix)
	if len(issues) == 0 {
		issues = checkFormatAssets(format, prefix, station, voices)
	}
	if len(issues) == 0 {
		return nil
	}
	fields := make([]apperrors.FieldError, len(issues))
	for i, issue := range issues {
		fields[i] = apperrors.FieldError(issue)
	}
	return &apperrors.ValidationError{Errors: fields}
}
