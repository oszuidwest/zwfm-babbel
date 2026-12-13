package services

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// stationVoiceDeleteTimeout bounds the delete transaction, which ignores
// request cancellation.
const stationVoiceDeleteTimeout = 10 * time.Second

// StationVoiceServiceDeps groups the collaborators required to validate and
// mutate station-voice relationships.
type StationVoiceServiceDeps struct {
	TxManager        repository.TxManager
	StationVoiceRepo *repository.StationVoiceRepository
	StationRepo      *repository.StationRepository
	VoiceRepo        *repository.VoiceRepository
	AudioSvc         *audio.Service
	Config           *config.Config
	Alerts           notify.Alerter
}

type stationVoiceRepository interface {
	Create(context.Context, models.StationVoice) (*models.StationVoice, error)
	GetByID(context.Context, int64) (*models.StationVoice, error)
	GetForUpdate(context.Context, int64) (*models.StationVoice, error)
	Update(context.Context, int64, *repository.StationVoiceUpdate) error
	IsCombinationTaken(context.Context, int64, int64, *int64) (bool, error)
	Delete(context.Context, int64) error
	UpdateAudio(context.Context, int64, string) error
	UpdateSegment(context.Context, int64, models.Segment, string, *float64) error
	List(context.Context, *repository.ListQuery) (*repository.ListResult[models.StationVoice], error)
}

// StationVoiceService manages station-voice relationships and their jingle,
// intro and outro files as one domain boundary.
type StationVoiceService struct {
	txManager        repository.TxManager
	stationVoiceRepo stationVoiceRepository
	stationRepo      *repository.StationRepository
	voiceRepo        *repository.VoiceRepository
	audioSvc         *audio.Service
	config           *config.Config
	alerts           notify.Alerter
}

// NewStationVoiceService returns a station-voice service wired to deps.
func NewStationVoiceService(deps StationVoiceServiceDeps) *StationVoiceService {
	return &StationVoiceService{
		txManager:        deps.TxManager,
		stationVoiceRepo: deps.StationVoiceRepo,
		stationRepo:      deps.StationRepo,
		voiceRepo:        deps.VoiceRepo,
		audioSvc:         deps.AudioSvc,
		config:           deps.Config,
		alerts:           notify.OrDiscard(deps.Alerts),
	}
}

// CreateStationVoiceRequest identifies the station, voice, mix point and bed
// options for a new station-voice relationship.
type CreateStationVoiceRequest struct {
	StationID  int64
	VoiceID    int64
	MixPoint   float64
	BedLoop    bool
	BedFadeOut float64
}

// UpdateStationVoiceRequest carries PATCH-style station-voice fields.
// Nil pointers leave the corresponding field unchanged.
type UpdateStationVoiceRequest struct {
	StationID  *int64
	VoiceID    *int64
	MixPoint   *float64
	BedLoop    *bool
	BedFadeOut *float64
}

// Create inserts a relationship after validating both parents and uniqueness in
// a single transaction.
func (s *StationVoiceService) Create(ctx context.Context, req *CreateStationVoiceRequest) (*models.StationVoice, error) {
	var result *models.StationVoice

	err := inTransaction(ctx, s.txManager, "StationVoice", apperrors.OpCreate, func(txCtx context.Context) error {
		if err := requireReference(txCtx, s.stationRepo.Exists, "StationVoice", "station_id", req.StationID); err != nil {
			return err
		}
		if err := requireReference(txCtx, s.voiceRepo.Exists, "StationVoice", "voice_id", req.VoiceID); err != nil {
			return err
		}

		taken, err := s.stationVoiceRepo.IsCombinationTaken(txCtx, req.StationID, req.VoiceID, nil)
		if err != nil {
			return apperrors.TranslateRepoError("StationVoice", apperrors.OpQuery, err)
		}
		if taken {
			return apperrors.Duplicate("StationVoice", "station_id/voice_id", fmt.Sprintf("%d/%d", req.StationID, req.VoiceID))
		}

		stationVoice, err := s.stationVoiceRepo.Create(txCtx, models.StationVoice{
			StationID:  req.StationID,
			VoiceID:    req.VoiceID,
			MixPoint:   req.MixPoint,
			BedLoop:    req.BedLoop,
			BedFadeOut: req.BedFadeOut,
		})
		if err != nil {
			if errors.Is(err, repository.ErrDuplicateKey) {
				return apperrors.Duplicate("StationVoice", "combination", "")
			}
			return apperrors.TranslateRepoError("StationVoice", apperrors.OpCreate, err)
		}

		result = stationVoice
		return nil
	})

	if err != nil {
		return nil, err
	}

	return result, nil
}

// Update applies relationship changes while preserving the uniqueness of the
// final station/voice pair. The jingle, intro and outro files are named after
// the pair, so the station and voice cannot change once one of them exists.
func (s *StationVoiceService) Update(ctx context.Context, id int64, req *UpdateStationVoiceRequest) (*models.StationVoice, error) {
	err := s.txManager.WithTransaction(ctx, func(txCtx context.Context) error {
		// The row lock makes a jingle write that has not committed yet finish
		// first, so the check sees it. An upload that loaded the pair before
		// this commit finds the pair changed and is refused.
		current, err := s.stationVoiceRepo.GetForUpdate(txCtx, id)
		if err != nil {
			return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpQuery, err)
		}
		// No pair change can succeed on this row, so report that before
		// validating the new pair.
		if hasAudio(current) && changesPair(current, req) {
			return apperrors.Conflict("stationvoice.jingle_locked",
				"station_id and voice_id cannot change while the station-voice has a jingle, intro or outro",
				"Create a station-voice for the new station and voice, upload its audio, then delete this one")
		}
		if err := s.validateUpdateRequest(txCtx, id, current, req); err != nil {
			return err
		}
		updates := &repository.StationVoiceUpdate{
			StationID:  req.StationID,
			VoiceID:    req.VoiceID,
			MixPoint:   req.MixPoint,
			BedLoop:    req.BedLoop,
			BedFadeOut: req.BedFadeOut,
		}
		if err := s.stationVoiceRepo.Update(txCtx, id, updates); err != nil {
			return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpUpdate, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return s.GetByID(ctx, id)
}

// hasAudio reports whether stationVoice records a file named after its pair.
func hasAudio(stationVoice *models.StationVoice) bool {
	return stationVoice.AudioFile != "" || stationVoice.IntroFile != "" || stationVoice.OutroFile != ""
}

// changesPair reports whether req moves stationVoice to another station or voice.
func changesPair(stationVoice *models.StationVoice, req *UpdateStationVoiceRequest) bool {
	return (req.StationID != nil && *req.StationID != stationVoice.StationID) ||
		(req.VoiceID != nil && *req.VoiceID != stationVoice.VoiceID)
}

// validateUpdateRequest checks that changed parents exist and that the final
// station/voice pair stays unique. Binding enforces ID and mix_point ranges.
func (s *StationVoiceService) validateUpdateRequest(ctx context.Context, id int64, current *models.StationVoice, req *UpdateStationVoiceRequest) error {
	if req.StationID != nil {
		if err := requireReference(ctx, s.stationRepo.Exists, "StationVoice", "station_id", *req.StationID); err != nil {
			return err
		}
	}
	if req.VoiceID != nil {
		if err := requireReference(ctx, s.voiceRepo.Exists, "StationVoice", "voice_id", *req.VoiceID); err != nil {
			return err
		}
	}

	if req.StationID != nil || req.VoiceID != nil {
		finalStationID := current.StationID
		finalVoiceID := current.VoiceID
		if req.StationID != nil {
			finalStationID = *req.StationID
		}
		if req.VoiceID != nil {
			finalVoiceID = *req.VoiceID
		}
		taken, err := s.stationVoiceRepo.IsCombinationTaken(ctx, finalStationID, finalVoiceID, &id)
		if err != nil {
			return apperrors.TranslateRepoError("StationVoice", apperrors.OpQuery, err)
		}
		if taken {
			return apperrors.Duplicate("StationVoice", "station_id/voice_id", fmt.Sprintf("%d/%d", finalStationID, finalVoiceID))
		}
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

// Delete removes a relationship and its jingle, intro and outro files. The row
// is locked before it is read, so a pair change or upload either commits
// first and is seen, or waits for the delete. The canonical files of the
// locked pair are removed even when the row recorded none, because an upload
// whose commit failed can leave one published. The files are removed before
// commit, while the uncommitted delete still blocks a replacement for the same
// pair, so the cleanup cannot remove the replacement's audio. A file that
// cannot be removed rolls the delete back, so a recreated pair never picks up
// stale audio; files removed before it stay removed. A failed commit can keep
// the row without its audio; bulletins then play without it until a new
// upload. The transaction ignores request cancellation, so a client that
// disconnects after the files are removed cannot roll the delete back;
// stationVoiceDeleteTimeout bounds it instead.
func (s *StationVoiceService) Delete(ctx context.Context, id int64) error {
	deleteCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stationVoiceDeleteTimeout)
	defer cancel()
	return inTransaction(deleteCtx, s.txManager, "StationVoice", apperrors.OpDelete, func(txCtx context.Context) error {
		stationVoice, err := s.stationVoiceRepo.GetForUpdate(txCtx, id)
		if err != nil {
			return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpQuery, err)
		}
		if err := s.stationVoiceRepo.Delete(txCtx, id); err != nil {
			return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpDelete, err)
		}

		for _, part := range s.pairFiles(stationVoice) {
			if err := removePairFile(id, stationVoice, part.name, part.path); err != nil {
				return err
			}
		}
		return nil
	})
}

// pairFile is one audio file named after a station-voice's pair.
type pairFile struct {
	name, path string
}

// pairFiles returns the canonical files of stationVoice's pair.
func (s *StationVoiceService) pairFiles(stationVoice *models.StationVoice) []pairFile {
	return []pairFile{
		{"jingle", utils.JinglePath(s.config, stationVoice.StationID, stationVoice.VoiceID)},
		{string(models.SegmentIntro), utils.SegmentPath(s.config, stationVoice.StationID, stationVoice.VoiceID, models.SegmentIntro)},
		{string(models.SegmentOutro), utils.SegmentPath(s.config, stationVoice.StationID, stationVoice.VoiceID, models.SegmentOutro)},
	}
}

// removePairFile removes the name file at path of station-voice id. A file
// that is already gone is not an error.
func removePairFile(id int64, stationVoice *models.StationVoice, name, path string) error {
	if err := os.Remove(path); err == nil {
		logger.Info("Removed station-voice audio file", "part", name, "station_voice_id", id,
			"station_id", stationVoice.StationID, "voice_id", stationVoice.VoiceID)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s %s of station-voice %d: %w", name, path, id, err)
	}
	return nil
}

// DeleteSegment clears the intro or outro of a station-voice and removes its
// file. Like Delete, it locks the row and removes the canonical file before
// commit, even when the row recorded none, so a concurrent upload publishes
// either before the delete and is removed, or after it. A file that cannot be
// removed rolls the change back. The transaction ignores request cancellation
// and is bounded by stationVoiceDeleteTimeout.
func (s *StationVoiceService) DeleteSegment(ctx context.Context, id int64, segment models.Segment) error {
	deleteCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stationVoiceDeleteTimeout)
	defer cancel()
	return inTransaction(deleteCtx, s.txManager, "StationVoice", apperrors.OpUpdate, func(txCtx context.Context) error {
		stationVoice, err := s.stationVoiceRepo.GetForUpdate(txCtx, id)
		if err != nil {
			return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpQuery, err)
		}
		if err := s.stationVoiceRepo.UpdateSegment(txCtx, id, segment, "", nil); err != nil {
			return apperrors.TranslateRepoErrorWithID("StationVoice", id, apperrors.OpUpdate, err)
		}
		return removePairFile(id, stationVoice, string(segment),
			utils.SegmentPath(s.config, stationVoice.StationID, stationVoice.VoiceID, segment))
	})
}

// ProcessJingle converts an uploaded audio file without changing its level
// and publishes it as the jingle of the already-loaded station-voice; see
// publish.
func (s *StationVoiceService) ProcessJingle(ctx context.Context, stationVoice *models.StationVoice, tempPath string) error {
	outputPath := utils.JinglePath(s.config, stationVoice.StationID, stationVoice.VoiceID)
	convertedPath, cleanup, err := utils.ProcessingPath(outputPath,
		fmt.Sprintf("station_%d_voice_%d", stationVoice.StationID, stationVoice.VoiceID))
	if err != nil {
		return apperrors.Audio("StationVoice", "convert", err)
	}
	defer cleanup()
	filename := utils.JingleFilename(stationVoice.StationID, stationVoice.VoiceID)

	if err := s.audioSvc.ConvertJingleToWAV(ctx, tempPath, convertedPath); err != nil {
		if errors.Is(err, audio.ErrUndecodable) {
			return undecodableUpload("jingle", err)
		}
		return apperrors.Audio("StationVoice", "convert", err)
	}

	return s.publish(ctx, stationVoice, publication{
		name:          "jingle",
		alertKey:      fmt.Sprintf("stationvoice:unrecorded-audio:%d", stationVoice.ID),
		convertedPath: convertedPath,
		outputPath:    outputPath,
		record: func(txCtx context.Context) error {
			return s.stationVoiceRepo.UpdateAudio(txCtx, stationVoice.ID, filename)
		},
	})
}

// ProcessSegment converts an uploaded intro or outro like story audio, to
// mono at -16 LUFS, since the newsreader speaks it, and publishes it for the
// already-loaded station-voice; see publish. A silent or undecodable upload
// is a client error in the field named after segment.
func (s *StationVoiceService) ProcessSegment(ctx context.Context, stationVoice *models.StationVoice, segment models.Segment, tempPath string) error {
	outputPath := utils.SegmentPath(s.config, stationVoice.StationID, stationVoice.VoiceID, segment)
	convertedPath, cleanup, err := utils.ProcessingPath(outputPath,
		fmt.Sprintf("station_%d_voice_%d_%s", stationVoice.StationID, stationVoice.VoiceID, segment))
	if err != nil {
		return apperrors.Audio("StationVoice", "convert", err)
	}
	defer cleanup()
	filename := utils.SegmentFilename(stationVoice.StationID, stationVoice.VoiceID, segment)

	duration, err := s.audioSvc.ConvertStoryToWAV(ctx, tempPath, convertedPath)
	if err != nil {
		if errors.Is(err, audio.ErrUndecodable) {
			return undecodableUpload(string(segment), err)
		}
		if silent, ok := errors.AsType[*audio.SilentError](err); ok {
			return apperrors.InvalidWithCause(string(segment), apperrors.CodeSilentAudio,
				"audio is silent or too quiet; check the recording level and input channel", silent)
		}
		return apperrors.Audio("StationVoice", "convert", err)
	}

	return s.publish(ctx, stationVoice, publication{
		name:          string(segment),
		alertKey:      fmt.Sprintf("stationvoice:unrecorded-%s:%d", segment, stationVoice.ID),
		convertedPath: convertedPath,
		outputPath:    outputPath,
		record: func(txCtx context.Context) error {
			return s.stationVoiceRepo.UpdateSegment(txCtx, stationVoice.ID, segment, filename, &duration)
		},
	})
}

// publication is a converted file waiting to become one of a station-voice's
// files.
type publication struct {
	// name is the part as clients know it: jingle, intro or outro.
	name                      string
	alertKey                  string
	convertedPath, outputPath string
	// record stores the canonical filename on the locked row.
	record func(context.Context) error
}

// publish renames p's converted file onto its canonical path and records it.
// It refuses to publish when the row moved to another pair since it was
// loaded, because the file is named after the loaded pair. The database
// stores the canonical filename, not the absolute output path.
// Publication ignores request cancellation and has its own deadline, so a
// disconnect cannot roll back an already-live file.
func (s *StationVoiceService) publish(ctx context.Context, stationVoice *models.StationVoice, p publication) error {
	// Check the pair and rename under the row lock, so a concurrent Update
	// cannot move the row and a concurrent Delete cannot remove the row and its
	// files before the rename. A failed check, update or rename rolls back and
	// keeps the old file; a failed commit leaves the new file published and may
	// leave the database outcome unknown.
	publishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), audioPublishTimeout)
	defer cancel()
	published := false
	err := s.txManager.WithTransaction(publishCtx, func(txCtx context.Context) error {
		current, err := s.stationVoiceRepo.GetForUpdate(txCtx, stationVoice.ID)
		if err != nil {
			return err
		}
		if current.StationID != stationVoice.StationID || current.VoiceID != stationVoice.VoiceID {
			return apperrors.Conflict("stationvoice.pair_changed",
				"the station-voice moved to another station or voice during the upload",
				fmt.Sprintf("Upload the %s again", p.name))
		}
		if err := p.record(txCtx); err != nil {
			return err
		}
		if err := os.Rename(p.convertedPath, p.outputPath); err != nil {
			return apperrors.Audio("StationVoice", "finalize", err)
		}
		published = true
		return nil
	})
	if err != nil {
		// A failed rename is already an audio error and a changed pair a
		// conflict. Anything else came from the transaction: begin, the row
		// read or update, or commit.
		if audioErr, ok := errors.AsType[*apperrors.AudioError](err); ok {
			return audioErr
		}
		if conflict, ok := errors.AsType[*apperrors.ConflictError](err); ok {
			return conflict
		}
		if published {
			err = fmt.Errorf("station-voice %d %s published to %s but commit failed: %w", stationVoice.ID, p.name, p.outputPath, err)
			// Report the live file now and per station-voice: on a timeout the
			// handler logs neither this cause nor an alert, and its database
			// alert is per route and waits for a threshold.
			logger.Error("Station-voice audio is live but its database record may be missing",
				"part", p.name, "station_voice_id", stationVoice.ID, "path", p.outputPath, "error", err)
			s.alerts.Alert(ctx, notify.Event{
				Key:     p.alertKey,
				Summary: fmt.Sprintf("Station-voice %d %s is live but its database record may be missing", stationVoice.ID, p.name),
				Details: err.Error() + fmt.Sprintf("\n\nUpload this station-voice's %s again to record it.", p.name),
			})
		}
		return apperrors.TranslateRepoErrorWithID("StationVoice", stationVoice.ID, apperrors.OpUpdate, err)
	}
	s.alerts.Resolve(ctx, p.alertKey,
		fmt.Sprintf("Station-voice %d %s recorded again", stationVoice.ID, p.name),
		fmt.Sprintf("A later publication saved the station-voice's %s file.", p.name))

	logger.Info("Processed audio for station-voice", "part", p.name, "station_voice_id", stationVoice.ID, "filename", p.outputPath)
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
