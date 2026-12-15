package services

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// maxFadeSeconds is the largest fade_seconds its DECIMAL(6,3) column holds.
const maxFadeSeconds = 999.999

// AssetUpload is the metadata sent with an asset's audio. Nil cues are unset.
type AssetUpload struct {
	Kind        models.AssetKind
	MixPoint    *float64
	LoopStart   *float64
	LoopEnd     *float64
	FadeSeconds *float64
}

// AssetService stores the named audio of stations and station-voices.
type AssetService struct {
	txManager repository.TxManager
	repo      *repository.AssetRepository
	audioSvc  *audio.Service
	config    *config.Config
}

// NewAssetService returns an asset service.
func NewAssetService(txManager repository.TxManager, repo *repository.AssetRepository, audioSvc *audio.Service, cfg *config.Config) *AssetService {
	return &AssetService{txManager: txManager, repo: repo, audioSvc: audioSvc, config: cfg}
}

// ownerResource names the owner of scope in errors.
func ownerResource(scope models.AssetScope) string {
	if scope == models.AssetScopeStationVoice {
		return "StationVoice"
	}
	return "Station"
}

// RequireOwner returns NotFound when the owner ownerID in scope is missing.
func (s *AssetService) RequireOwner(ctx context.Context, scope models.AssetScope, ownerID int64) error {
	return requireExists(ctx, func(ctx context.Context, id int64) (bool, error) {
		return s.repo.OwnerExists(ctx, scope, id)
	}, ownerResource(scope), ownerID)
}

// List returns the assets of the owner ownerID in scope.
func (s *AssetService) List(ctx context.Context, scope models.AssetScope, ownerID int64) ([]models.Asset, error) {
	if err := s.RequireOwner(ctx, scope, ownerID); err != nil {
		return nil, err
	}
	assets, err := s.repo.List(ctx, scope, ownerID)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Asset", apperrors.OpQuery, err)
	}
	return assets, nil
}

// Get returns the asset in slot of the owner ownerID in scope.
func (s *AssetService) Get(ctx context.Context, scope models.AssetScope, ownerID int64, slot string) (*models.Asset, error) {
	asset, err := s.repo.ResolveAsset(ctx, scope, ownerID, slot)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, apperrors.NotFoundWithCause("Asset", err)
	}
	if err != nil {
		return nil, apperrors.TranslateRepoError("Asset", apperrors.OpQuery, err)
	}
	return asset, nil
}

// Path returns the absolute path of the file of asset.
func (s *AssetService) Path(asset *models.Asset) string {
	return utils.AssetPath(s.config, asset.File)
}

// Upload converts the audio at tempPath for slot and publishes it with u,
// creating or replacing the asset. It reports whether it created the asset.
// The cues are checked before the conversion and again against the length of
// the converted audio. An existing asset keeps its file and metadata when the
// upload fails; its old file is removed after the replacement commits.
func (s *AssetService) Upload(ctx context.Context, scope models.AssetScope, ownerID int64, slot string,
	u AssetUpload, tempPath string,
) (*models.Asset, bool, error) {
	// The columns keep milliseconds; check the values they will hold.
	for _, cue := range []*float64{u.MixPoint, u.LoopStart, u.LoopEnd, u.FadeSeconds} {
		if cue != nil {
			*cue = roundMillis(*cue)
		}
	}
	if err := validateAssetUpload(u, math.Inf(1)); err != nil {
		return nil, false, err
	}
	file := utils.NewAssetFilename()
	// The conversion directory sits directly in ProcessedPath, where the
	// cleanup of abandoned conversions looks.
	convertedPath, cleanup, err := utils.ProcessingPath(filepath.Join(s.config.Audio.ProcessedPath, file), "asset")
	if err != nil {
		return nil, false, apperrors.Audio("Asset", "convert", err)
	}
	defer cleanup()

	duration, err := s.convert(ctx, u.Kind, tempPath, convertedPath)
	if err != nil {
		if rejected := rejectedUpload("audio", err); rejected != nil {
			return nil, false, rejected
		}
		return nil, false, apperrors.Audio("Asset", "convert", err)
	}
	duration = roundMillis(duration)
	if err := validateAssetUpload(u, duration); err != nil {
		return nil, false, err
	}

	asset := &models.Asset{
		Slot: slot, Kind: u.Kind, File: file, DurationSeconds: duration,
		MixPoint: u.MixPoint, LoopStart: u.LoopStart, LoopEnd: u.LoopEnd, FadeSeconds: u.FadeSeconds,
	}
	stored, oldFile, err := s.publish(ctx, scope, ownerID, asset, convertedPath)
	if err != nil {
		return nil, false, err
	}
	if oldFile != "" {
		removeAssetFiles(s.config, []string{oldFile})
	}
	return stored, oldFile == "", nil
}

// convert converts speech like story audio and keeps the level of a sound.
// It returns the length of the converted audio in seconds.
func (s *AssetService) convert(ctx context.Context, kind models.AssetKind, inputPath, outputPath string) (float64, error) {
	if kind == models.AssetSpeech {
		return s.audioSvc.ConvertStoryToWAV(ctx, inputPath, outputPath)
	}
	if err := s.audioSvc.ConvertJingleToWAV(ctx, inputPath, outputPath); err != nil {
		return 0, err
	}
	return s.audioSvc.Duration(ctx, outputPath)
}

// publish stores asset under the owner's row lock and renames the converted
// file onto its path before the commit. It returns the stored asset and the
// file of the asset it replaced. Publication ignores request cancellation
// and has its own deadline, so a disconnect cannot roll back a live file. A
// failed commit leaves the new file and the old one, since the outcome is
// unknown.
func (s *AssetService) publish(ctx context.Context, scope models.AssetScope, ownerID int64, asset *models.Asset,
	convertedPath string,
) (*models.Asset, string, error) {
	finalPath := s.Path(asset)
	publishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), audioPublishTimeout)
	defer cancel()
	var stored *models.Asset
	var oldFile string
	renamed := false
	err := inTransaction(publishCtx, s.txManager, "Asset", apperrors.OpUpdate, func(txCtx context.Context) error {
		if err := s.repo.LockOwner(txCtx, scope, ownerID); err != nil {
			return apperrors.TranslateRepoErrorWithID(ownerResource(scope), ownerID, apperrors.OpQuery, err)
		}
		var existingID int64
		existing, err := s.repo.ResolveAsset(txCtx, scope, ownerID, asset.Slot)
		switch {
		case err == nil:
			existingID, oldFile = existing.ID, existing.File
		case !errors.Is(err, repository.ErrNotFound):
			return apperrors.TranslateRepoError("Asset", apperrors.OpQuery, err)
		}
		if err := s.repo.Save(txCtx, scope, ownerID, existingID, asset); err != nil {
			return apperrors.TranslateRepoError("Asset", apperrors.OpUpdate, err)
		}
		if stored, err = s.repo.ResolveAsset(txCtx, scope, ownerID, asset.Slot); err != nil {
			return apperrors.TranslateRepoError("Asset", apperrors.OpQuery, err)
		}
		if err := os.Rename(convertedPath, finalPath); err != nil {
			return apperrors.Audio("Asset", "finalize", err)
		}
		renamed = true
		return nil
	})
	if err != nil {
		if renamed {
			// Uploading the asset again records it.
			logger.Error("Asset audio is live but its database record may be missing",
				"scope", scope, "owner_id", ownerID, "slot", asset.Slot, "path", finalPath, "error", err)
		}
		return nil, "", err
	}
	logger.Info("Published asset", "scope", scope, "owner_id", ownerID, "slot", asset.Slot, "path", finalPath)
	return stored, oldFile, nil
}

// Delete removes the asset in slot of the owner ownerID in scope, then its
// file. The delete ignores request cancellation; stationVoiceDeleteTimeout
// bounds it.
func (s *AssetService) Delete(ctx context.Context, scope models.AssetScope, ownerID int64, slot string) error {
	deleteCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stationVoiceDeleteTimeout)
	defer cancel()
	var file string
	err := inTransaction(deleteCtx, s.txManager, "Asset", apperrors.OpDelete, func(txCtx context.Context) error {
		if err := s.repo.LockOwner(txCtx, scope, ownerID); err != nil {
			return apperrors.TranslateRepoErrorWithID(ownerResource(scope), ownerID, apperrors.OpQuery, err)
		}
		asset, err := s.Get(txCtx, scope, ownerID, slot)
		if err != nil {
			return err
		}
		file = asset.File
		if err := s.repo.Delete(txCtx, scope, ownerID, slot); err != nil {
			return apperrors.TranslateRepoError("Asset", apperrors.OpDelete, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	removeAssetFiles(s.config, []string{file})
	return nil
}

// removeAssetFiles removes the asset files of committed deletes and logs a
// failure, which leaves an unused file.
func removeAssetFiles(cfg *config.Config, files []string) {
	for _, file := range files {
		path := utils.AssetPath(cfg, file)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			logger.Error("Failed to remove asset file", "path", path, "error", err)
		}
	}
}

// roundMillis rounds seconds to whole milliseconds, as the DECIMAL columns do.
func roundMillis(seconds float64) float64 {
	return math.Round(seconds*1000) / 1000
}

// validateAssetUpload checks the kind and cues of u against duration, the
// length of the audio in seconds or +Inf before it is known.
func validateAssetUpload(u AssetUpload, duration float64) error {
	var errs []apperrors.FieldError
	add := func(field, code, message string) {
		errs = append(errs, apperrors.FieldError{Field: field, Code: code, Message: message})
	}
	switch u.Kind {
	case models.AssetSpeech, models.AssetSound:
	case "":
		add("kind", apperrors.CodeRequired, "kind is required")
	default:
		add("kind", apperrors.CodeInvalidChoice, "must be speech or sound")
	}
	cues := []struct {
		field string
		value *float64
		max   float64
	}{
		{"mix_point", u.MixPoint, duration},
		{"loop_start", u.LoopStart, duration},
		{"loop_end", u.LoopEnd, duration},
		{"fade_seconds", u.FadeSeconds, maxFadeSeconds},
	}
	for _, cue := range cues {
		switch v := cue.value; {
		case v == nil:
		case u.Kind == models.AssetSpeech:
			add(cue.field, apperrors.CodeUnsupported, "only a sound asset has cues")
		case math.IsNaN(*v) || *v < 0 || *v > cue.max:
			message := "must not be negative"
			if !math.IsInf(cue.max, 1) {
				message = fmt.Sprintf("must be between 0 and %.3f", cue.max)
			}
			add(cue.field, apperrors.CodeOutOfRange, message)
		}
	}
	switch {
	case (u.LoopStart == nil) != (u.LoopEnd == nil):
		field := "loop_end"
		if u.LoopStart == nil {
			field = "loop_start"
		}
		add(field, apperrors.CodeRequired, "loop_start and loop_end are set together")
	case u.LoopStart != nil && *u.LoopStart >= *u.LoopEnd:
		add("loop_end", apperrors.CodeOutOfRange, "must be after loop_start")
	}
	if len(errs) > 0 {
		return &apperrors.ValidationError{Errors: errs}
	}
	return nil
}
