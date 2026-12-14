// Package services provides business logic services for the Babbel API.
package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/tts"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
	"gorm.io/datatypes"
)

// StoryServiceDeps groups the collaborators required for story persistence,
// audio processing, text-to-speech generation, and pronunciation injection.
type StoryServiceDeps struct {
	StoryRepo             *repository.StoryRepository
	VoiceRepo             *repository.VoiceRepository
	AudioSvc              *audio.Service
	TTSSvc                *tts.Service
	TTSSettingsSvc        *TTSSettingsService
	PronunciationInjector *PronunciationInjector
	Config                *config.Config
	Alerts                notify.Alerter
	TxManager             repository.TxManager
}

// audioPublishTimeout bounds a story or jingle publication transaction, which
// ignores request cancellation.
const audioPublishTimeout = 10 * time.Second

type storyRepository interface {
	Create(context.Context, *repository.StoryCreateData) (*models.Story, error)
	GetByID(context.Context, int64) (*models.Story, error)
	GetByIDForWrite(context.Context, int64) (*models.Story, error)
	Update(context.Context, int64, *repository.StoryUpdate) error
	Exists(context.Context, int64) (bool, error)
	SoftDelete(context.Context, int64, *int64) error
	Restore(ctx context.Context, id int64, actorUserID, deleteEventID *int64) error
	UpdateAudio(context.Context, int64, repository.StoryAudioUpdate) error
	List(context.Context, *repository.ListQuery) (*repository.ListResult[models.Story], error)
}

type speechGenerator interface {
	GenerateSpeech(context.Context, string, string, tts.Options) ([]byte, error)
}

type ttsSettingsGetter interface {
	Get(context.Context) (*models.TTSSettings, error)
}

// StoryService coordinates story lifecycle changes, audio publication, and
// text-to-speech generation.
type StoryService struct {
	storyRepo             storyRepository
	voiceRepo             *repository.VoiceRepository
	audioSvc              *audio.Service
	ttsSvc                speechGenerator
	ttsSettingsSvc        ttsSettingsGetter
	pronunciationInjector *PronunciationInjector
	config                *config.Config
	alerts                notify.Alerter
	txManager             repository.TxManager
}

// NewStoryService wires story business logic to its dependencies.
func NewStoryService(deps StoryServiceDeps) *StoryService {
	if deps.PronunciationInjector == nil || deps.TxManager == nil {
		panic("services: NewStoryService requires a non-nil pronunciation injector and transaction manager")
	}
	return &StoryService{
		storyRepo:             deps.StoryRepo,
		voiceRepo:             deps.VoiceRepo,
		audioSvc:              deps.AudioSvc,
		ttsSvc:                deps.TTSSvc,
		ttsSettingsSvc:        deps.TTSSettingsSvc,
		pronunciationInjector: deps.PronunciationInjector,
		config:                deps.Config,
		alerts:                notify.OrDiscard(deps.Alerts),
		txManager:             deps.TxManager,
	}
}

// CreateStoryRequest carries the fields for creating a scheduled story.
// Dates use YYYY-MM-DD in the server's local timezone.
type CreateStoryRequest struct {
	ActorUserID *int64

	Title      string
	Text       string
	VoiceID    *int64
	Status     string
	StartDate  string
	EndDate    string
	Weekdays   models.Weekdays
	IsBreaking bool
	Metadata   *datatypes.JSONMap

	ExternalID  *string
	ExternalURL *string
}

// UpdateStoryRequest carries PATCH-style story fields; nil leaves a field unchanged.
// Dates use YYYY-MM-DD in the server's local timezone.
type UpdateStoryRequest struct {
	ActorUserID *int64

	Title      *string
	Text       *string
	VoiceID    *int64
	Status     *string
	StartDate  *string
	EndDate    *string
	Weekdays   *models.Weekdays
	IsBreaking *bool
	Metadata   *datatypes.JSONMap
}

// Create checks the dates and optional voice, persists a story, and returns its ID.
func (s *StoryService) Create(ctx context.Context, req *CreateStoryRequest) (int64, error) {
	startDate, err := parseStoryDate("start_date", req.StartDate)
	if err != nil {
		return 0, err
	}

	endDate, err := parseStoryDate("end_date", req.EndDate)
	if err != nil {
		return 0, err
	}

	if err := checkDateRange(startDate, endDate, "end_date"); err != nil {
		return 0, err
	}

	if req.VoiceID != nil {
		if err := requireReference(ctx, s.voiceRepo.Exists, "Story", "voice_id", *req.VoiceID); err != nil {
			return 0, err
		}
	}

	data := &repository.StoryCreateData{
		ActorUserID: req.ActorUserID,
		Title:       req.Title,
		Text:        req.Text,
		VoiceID:     req.VoiceID,
		Status:      req.Status,
		StartDate:   startDate,
		EndDate:     endDate,
		Weekdays:    req.Weekdays,
		IsBreaking:  req.IsBreaking,
		Metadata:    req.Metadata,
		ExternalID:  req.ExternalID,
		ExternalURL: req.ExternalURL,
	}

	story, err := s.storyRepo.Create(ctx, data)
	if err != nil {
		return 0, apperrors.TranslateRepoError("Story", apperrors.OpCreate, err)
	}

	return story.ID, nil
}

// Update applies a partial story update and validates the effective date range,
// including the existing date when only one side of the range changes.
func (s *StoryService) Update(ctx context.Context, id int64, req *UpdateStoryRequest) (*models.Story, error) {
	existing, err := s.storyRepo.GetByIDForWrite(ctx, id)
	if err != nil {
		return nil, apperrors.TranslateRepoErrorWithID("Story", id, apperrors.OpQuery, err)
	}

	startDate, endDate, err := s.parseDateUpdates(req)
	if err != nil {
		return nil, err
	}

	if startDate != nil || endDate != nil {
		start, end := startDate, endDate
		if start == nil {
			start = (*time.Time)(&existing.StartDate)
		}
		if end == nil {
			end = (*time.Time)(&existing.EndDate)
		}
		// Blame the date the client sent; with both, the end date is out of order.
		field := "end_date"
		if endDate == nil {
			field = "start_date"
		}
		if err := checkDateRange(*start, *end, field); err != nil {
			return nil, err
		}
	}

	if req.VoiceID != nil {
		if err := requireReference(ctx, s.voiceRepo.Exists, "Story", "voice_id", *req.VoiceID); err != nil {
			return nil, err
		}
	}

	updates := &repository.StoryUpdate{
		ActorUserID: req.ActorUserID,
		Title:       req.Title,
		Text:        req.Text,
		VoiceID:     req.VoiceID,
		Status:      req.Status,
		StartDate:   (*models.Date)(startDate),
		EndDate:     (*models.Date)(endDate),
		Weekdays:    req.Weekdays,
		Metadata:    req.Metadata,
		IsBreaking:  req.IsBreaking,
	}

	if err := s.storyRepo.Update(ctx, id, updates); err != nil {
		return nil, apperrors.TranslateRepoErrorWithID("Story", id, apperrors.OpUpdate, err)
	}

	return s.GetByID(ctx, id)
}

func checkDateRange(start, end time.Time, field string) error {
	if !end.Before(start) {
		return nil
	}
	return apperrors.Invalid(field, apperrors.CodeDateOrder, "end_date cannot be before start_date")
}

// parseStoryDate parses a YYYY-MM-DD date in the server's local timezone.
func parseStoryDate(field, value string) (time.Time, error) {
	parsed, err := time.ParseInLocation(time.DateOnly, value, time.Local)
	if err != nil {
		return time.Time{}, apperrors.Invalid(field, apperrors.CodeInvalidFormat, "must be in YYYY-MM-DD format")
	}
	return parsed, nil
}

func (s *StoryService) parseDateUpdates(req *UpdateStoryRequest) (*time.Time, *time.Time, error) {
	var startDate, endDate *time.Time

	if req.StartDate != nil {
		parsed, err := parseStoryDate("start_date", *req.StartDate)
		if err != nil {
			return nil, nil, err
		}
		startDate = &parsed
	}

	if req.EndDate != nil {
		parsed, err := parseStoryDate("end_date", *req.EndDate)
		if err != nil {
			return nil, nil, err
		}
		endDate = &parsed
	}

	return startDate, endDate, nil
}

// GetByID loads a story and maps repository misses to a domain not-found error.
func (s *StoryService) GetByID(ctx context.Context, id int64) (*models.Story, error) {
	story, err := s.storyRepo.GetByID(ctx, id)
	if err != nil {
		return nil, apperrors.TranslateRepoErrorWithID("Story", id, apperrors.OpQuery, err)
	}

	return story, nil
}

// GetByIDForWrite loads a story before writing, reporting deleted stories separately.
func (s *StoryService) GetByIDForWrite(ctx context.Context, id int64) (*models.Story, error) {
	story, err := s.storyRepo.GetByIDForWrite(ctx, id)
	if err != nil {
		return nil, apperrors.TranslateRepoErrorWithID("Story", id, apperrors.OpQuery, err)
	}
	return story, nil
}

// CheckAudioUpload checks that story id is writable and has or is given a voice,
// so its audio is attributed to a voice, and returns the update for ProcessAudio.
func (s *StoryService) CheckAudioUpload(ctx context.Context, id int64, voiceID, actorUserID *int64) (repository.StoryAudioUpdate, error) {
	story, u, err := s.prepareAudio(ctx, id, voiceID, actorUserID)
	if err == nil && story.VoiceID == nil {
		err = apperrors.Conflict("story.no_voice", "Story has no voice assigned for audio upload",
			"Assign a voice to the story first")
	}
	return u, err
}

// prepareAudio loads story id for new audio and makes a given voiceID its
// voice, rejecting an unknown one as Update does. The update keeps the voice read here.
func (s *StoryService) prepareAudio(ctx context.Context, id int64, voiceID, actorUserID *int64) (*models.Story, repository.StoryAudioUpdate, error) {
	story, err := s.GetByIDForWrite(ctx, id)
	if err != nil {
		return nil, repository.StoryAudioUpdate{}, err
	}
	u := repository.StoryAudioUpdate{ActorUserID: actorUserID, ReadVoiceID: story.VoiceID, VoiceID: voiceID}
	if voiceID == nil {
		return story, u, nil
	}
	story.VoiceID = voiceID
	if story.Voice, err = s.voiceRepo.GetByID(ctx, *voiceID); errors.Is(err, repository.ErrNotFound) {
		return nil, u, apperrors.Invalid("voice_id", apperrors.CodeNotFound, fmt.Sprintf("no resource with id %d", *voiceID))
	}
	return story, u, apperrors.TranslateRepoError("Story", apperrors.OpQuery, err)
}

// Exists reports whether a story with the given ID exists.
func (s *StoryService) Exists(ctx context.Context, id int64) (bool, error) {
	exists, err := s.storyRepo.Exists(ctx, id)
	if err != nil {
		return false, apperrors.TranslateRepoError("Story", apperrors.OpQuery, err)
	}
	return exists, nil
}

// SoftDelete hides a story without removing its row.
func (s *StoryService) SoftDelete(ctx context.Context, id int64, actorUserID *int64) error {
	err := s.storyRepo.SoftDelete(ctx, id, actorUserID)
	if err != nil {
		return apperrors.TranslateRepoErrorWithID("Story", id, apperrors.OpDelete, err)
	}

	return nil
}

// Restore restores and updates a story atomically, including its audit events.
// update must be non-nil; an empty update only restores. For a deleted story, a
// deleteEventID that is not its current deletion is a story.delete_event_mismatch conflict.
func (s *StoryService) Restore(ctx context.Context, id int64, update *UpdateStoryRequest, deleteEventID *int64) (*models.Story, error) {
	var story *models.Story
	err := inTransaction(ctx, s.txManager, "Story", apperrors.OpUpdate, func(txCtx context.Context) error {
		if err := s.storyRepo.Restore(txCtx, id, update.ActorUserID, deleteEventID); err != nil {
			if errors.Is(err, repository.ErrDeleteEventMismatch) {
				return apperrors.ConflictWithCause("story.delete_event_mismatch",
					fmt.Sprintf("Delete event %d is not the current deletion of story %d", *deleteEventID, id),
					"Read the latest delete audit event of the story and decide again", err)
			}
			return apperrors.TranslateRepoErrorWithID("Story", id, apperrors.OpUpdate, err)
		}
		var err error
		story, err = s.Update(txCtx, id, update)
		return err
	})
	if err != nil {
		return nil, err
	}

	return story, nil
}

// ProcessAudio converts uploaded audio and atomically replaces the published file.
func (s *StoryService) ProcessAudio(ctx context.Context, storyID int64, tempPath string, u repository.StoryAudioUpdate) error {
	u.Action = models.AuditActionAudio
	err := s.publishAudio(ctx, storyID, tempPath, u)
	// The AudioError message omits its cause, which has ffprobe's message.
	if rejected := rejectedUpload("audio", errors.Unwrap(err)); rejected != nil {
		return rejected
	}
	return err
}

// rejectedUpload returns the client error in field for an upload that err
// shows is not decodable audio, or is silent or too quiet, and nil otherwise.
// The cause carries ffprobe's message or the loudness for the log.
func rejectedUpload(field string, err error) error {
	if errors.Is(err, audio.ErrUndecodable) {
		return apperrors.InvalidWithCause(field, apperrors.CodeUndecodable,
			"the file cannot be decoded as audio; check that it is a complete, valid audio file", err)
	}
	if silent, ok := errors.AsType[*audio.SilentError](err); ok {
		return apperrors.InvalidWithCause(field, apperrors.CodeSilentAudio,
			"audio is silent or too quiet; check the recording level and input channel", silent)
	}
	return nil
}

// publishAudio converts audio at tempPath and publishes it with u, recording
// u.Action in the story's history. Cancelling ctx stops the conversion;
// publication then ignores cancellation and is bounded by audioPublishTimeout.
// If u is refused, audio that arrived during processing stays and the new file
// is dropped.
func (s *StoryService) publishAudio(ctx context.Context, storyID int64, tempPath string, u repository.StoryAudioUpdate) error {
	finalPath := utils.StoryPath(s.config, storyID)
	convertedPath, cleanup, err := utils.ProcessingPath(finalPath, fmt.Sprintf("story_%d", storyID))
	if err != nil {
		return apperrors.Audio("Story", "convert", err)
	}
	defer cleanup()

	duration, err := s.audioSvc.ConvertStoryToWAV(ctx, tempPath, convertedPath)
	if err != nil {
		return apperrors.Audio("Story", "convert", err)
	}

	// Publish in the transaction, after the row and audit writes; their failure
	// preserves old audio. A failed rename rolls back both writes. A later
	// commit failure leaves the new file published and may leave the database
	// outcome unknown.
	//
	// A client disconnect after the rename must not roll back the row and
	// audit event behind the live file.
	publishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), audioPublishTimeout)
	defer cancel()
	alertKey := fmt.Sprintf("story:unrecorded-audio:%d", storyID)
	published := false
	err = s.txManager.WithTransaction(publishCtx, func(txCtx context.Context) error {
		u.AudioFile, u.DurationSeconds = utils.StoryFilename(storyID), duration
		if err := s.storyRepo.UpdateAudio(txCtx, storyID, u); err != nil {
			return err
		}
		if err := os.Rename(convertedPath, finalPath); err != nil {
			return apperrors.Audio("Story", "finalize", err)
		}
		published = true
		return nil
	})
	if err != nil {
		// A failed rename is already an audio error. Anything else came from
		// the transaction: begin, the row and audit writes, or commit.
		if audioErr, ok := errors.AsType[*apperrors.AudioError](err); ok {
			return audioErr
		}
		if errors.Is(err, repository.ErrStoryHasAudio) {
			return errStoryAudioExists
		}
		if errors.Is(err, repository.ErrStoryVoiceChanged) {
			return apperrors.Conflict("story.voice_changed", "Story voice changed during processing", "Check the voice and try again")
		}
		if published {
			err = fmt.Errorf("story %d audio published to %s but commit failed: %w", storyID, finalPath, err)
			// Report the live file now and per story: on a timeout the handler
			// logs neither this cause nor an alert, and its database alert is
			// per route and waits for a threshold.
			logger.Error("Story audio is live but its database record may be missing",
				"story_id", storyID, "path", finalPath, "error", err)
			s.alerts.Alert(ctx, notify.Event{
				Key:     alertKey,
				Summary: fmt.Sprintf("Story %d audio is live but its database record may be missing", storyID),
				Details: err.Error() + "\n\nPublish this story's audio again to record it.",
			})
		}
		return apperrors.TranslateRepoErrorWithID("Story", storyID, apperrors.OpUpdate, err)
	}
	s.alerts.Resolve(ctx, alertKey,
		fmt.Sprintf("Story %d audio recorded again", storyID),
		"A later publication saved the story's audio file and history.")

	logger.Info("Processed audio for story", "story_id", storyID, "filename", finalPath, "duration_s", duration)
	return nil
}

// List retrieves stories with filtering, sorting, and pagination.
func (s *StoryService) List(
	ctx context.Context,
	query *repository.ListQuery,
) (*repository.ListResult[models.Story], error) {
	result, err := s.storyRepo.List(ctx, query)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Story", apperrors.OpQuery, err)
	}
	return result, nil
}

// GenerateTTS creates story audio through the configured text-to-speech service.
// Existing audio is preserved unless force is true. A given voiceID speaks it.
func (s *StoryService) GenerateTTS(ctx context.Context, storyID int64, force bool, voiceID, actorUserID *int64) error {
	story, u, err := s.prepareAudio(ctx, storyID, voiceID, actorUserID)
	if err != nil {
		return err
	}
	u.Action, u.KeepExisting = models.AuditActionTTS, !force

	if err := validateStoryTTSPrerequisites(story, force); err != nil {
		return err
	}

	settings, err := s.ttsSettingsSvc.Get(ctx)
	if err != nil {
		return err
	}

	processedText, err := s.pronunciationInjector.Apply(ctx, story.Text)
	if err != nil {
		return err
	}

	finalText := composeTTSText(processedText, settings.TTSStylePrefix)
	if err := validateTTSTextLength(finalText); err != nil {
		return err
	}
	options := ttsOptionsFromSettings(settings)

	audioData, err := s.ttsSvc.GenerateSpeech(
		tts.ContextWithStoryID(ctx, storyID),
		finalText,
		*story.Voice.ElevenLabsVoiceID,
		options,
	)
	if err != nil {
		s.alertTTSError(ctx, storyID, err)
		return translateTTSError(err)
	}

	tempPath, err := utils.WriteTempFile(s.config.Audio.TempPath, bytes.NewReader(audioData), fmt.Sprintf("tts_story_%d_*.opus", storyID))
	if err != nil {
		return apperrors.Audio("Story", "tts_write_temp", err)
	}
	defer func() {
		if err := os.Remove(tempPath); err != nil && !os.IsNotExist(err) {
			logger.Warn("Failed to remove TTS temp file", "path", tempPath, "error", err)
		}
	}()

	if err := s.publishAudio(ctx, storyID, tempPath, u); err != nil {
		if errors.Is(err, audio.ErrUndecodable) {
			// AudioError omits its cause from Error(); retain ffprobe's message
			// for both the handler's log and the operational alert.
			cause := errors.Unwrap(err)
			s.alertTTSError(ctx, storyID, cause)
			return apperrors.Upstream("TTS", "ElevenLabs", http.StatusBadGateway,
				"ElevenLabs returned audio that could not be decoded; try again", cause)
		}
		if silent, ok := errors.AsType[*audio.SilentError](err); ok {
			// The cause carries the loudness for the handler's Warn log.
			s.alertTTSError(ctx, storyID, silent)
			return apperrors.Upstream("TTS", "ElevenLabs", http.StatusBadGateway,
				"ElevenLabs returned silent audio; try again", silent)
		}
		return err
	}
	s.resolveTTSAlerts(ctx)
	return nil
}

// alertTTSError maps operational TTS failures to stable alert categories.
func (s *StoryService) alertTTSError(ctx context.Context, storyID int64, err error) {
	if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	event := notify.Event{
		Key:               "tts:upstream",
		Summary:           "ElevenLabs TTS is repeatedly unavailable",
		Details:           fmt.Sprintf("Story %d: %v", storyID, err),
		RequiresThreshold: true,
	}
	if apiErr, ok := errors.AsType[*tts.APIError](err); ok {
		switch apiErr.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			event.Key = "tts:credentials"
			event.Summary = "ElevenLabs credentials are invalid or expired"
			event.RequiresThreshold = false
		case http.StatusTooManyRequests:
			event.Key = "tts:rate-limit"
			event.Summary = "ElevenLabs quota or rate limit is repeatedly exceeded"
		case http.StatusNotFound:
			return // A missing voice is user-actionable, not an incident.
		}
	}
	s.alerts.Alert(ctx, event)
}

// resolveTTSAlerts clears all TTS incidents after successful synthesis.
func (s *StoryService) resolveTTSAlerts(ctx context.Context) {
	s.alerts.Resolve(ctx, "tts:credentials", "ElevenLabs credentials recovered", "TTS generation succeeded again.")
	s.alerts.Resolve(ctx, "tts:rate-limit", "ElevenLabs capacity recovered", "TTS generation succeeded again.")
	s.alerts.Resolve(ctx, "tts:upstream", "ElevenLabs service recovered", "TTS generation succeeded again.")
}

var errStoryAudioExists = apperrors.Conflict("story.audio_exists", "Story already has audio",
	"Use ?force=true to overwrite the existing audio")

func validateStoryTTSPrerequisites(story *models.Story, force bool) error {
	if story.AudioFile != "" && !force {
		return errStoryAudioExists
	}
	if story.Text == "" {
		return apperrors.Conflict("story.no_text", "Story has no text for TTS generation",
			"Add text to the story first")
	}
	if story.VoiceID == nil {
		return apperrors.Conflict("story.no_voice", "Story has no voice assigned for TTS generation",
			"Assign a voice to the story first")
	}
	if story.Voice == nil || story.Voice.ElevenLabsVoiceID == nil || *story.Voice.ElevenLabsVoiceID == "" {
		return apperrors.Conflict("voice.no_elevenlabs_id", "Voice has no ElevenLabs voice ID configured",
			"Set elevenlabs_voice_id on the voice first")
	}
	return nil
}

func composeTTSText(text, prefix string) string {
	if strings.TrimSpace(prefix) == "" {
		return text
	}
	return prefix + "\n" + text
}

func validateTTSTextLength(text string) error {
	count := utf8.RuneCountInString(text)
	if count <= tts.MaxInputChars {
		return nil
	}

	return apperrors.Conflict(
		"story.tts_text_too_long",
		fmt.Sprintf("Text with style prefix has %d characters; ElevenLabs accepts at most %d", count, tts.MaxInputChars),
		"Shorten the story text or the TTS style prefix",
	)
}

func ttsOptionsFromSettings(settings *models.TTSSettings) tts.Options {
	return tts.Options{
		Stability:              settings.Stability,
		ApplyTextNormalization: settings.ApplyTextNormalization,
		Seed:                   settings.Seed,
	}
}

func translateTTSError(err error) error {
	if apiErr, ok := errors.AsType[*tts.APIError](err); ok {
		switch apiErr.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return apperrors.Upstream(
				"TTS",
				"ElevenLabs",
				http.StatusServiceUnavailable,
				"Check the ElevenLabs API key and account access",
				apiErr,
			)
		case http.StatusNotFound:
			return apperrors.ConflictWithCause("voice.elevenlabs_not_found", "ElevenLabs does not know the configured voice ID",
				"Check elevenlabs_voice_id on the story's voice", apiErr)
		case http.StatusTooManyRequests:
			return apperrors.RateLimited("TTS", apiErr.RetryAfter, apiErr)
		case http.StatusUnprocessableEntity:
			return apperrors.Upstream("TTS", "ElevenLabs", http.StatusBadGateway,
				"ElevenLabs rejected the generated request; check the TTS settings", apiErr)
		default:
			return apperrors.Upstream(
				"TTS",
				"ElevenLabs",
				http.StatusBadGateway,
				"Please try again later",
				apiErr,
			)
		}
	}
	if transportErr, ok := errors.AsType[*tts.TransportError](err); ok {
		return apperrors.Upstream("TTS", "ElevenLabs", http.StatusBadGateway,
			"ElevenLabs could not be reached; try again later", transportErr)
	}
	return apperrors.Audio("Story", "tts_generate", err)
}
