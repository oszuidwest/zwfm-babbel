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

// audioPublishTimeout bounds a story or asset publication or an asset delete, which
// ignores request cancellation.
const audioPublishTimeout = 10 * time.Second

type storyRepository interface {
	Create(context.Context, *repository.StoryCreateData) (*models.Story, error)
	GetByID(context.Context, int64) (*models.Story, error)
	GetByIDForWrite(context.Context, int64) (*models.Story, error)
	UpdateAndRead(context.Context, int64, *repository.StoryUpdate) (*models.Story, error)
	Exists(context.Context, int64) (bool, error)
	SoftDelete(ctx context.Context, id int64, actorUserID *int64, ifMatch []string) error
	Restore(ctx context.Context, id int64, actorUserID, deleteEventID *int64, ifMatch []string) error
	UpdateAudio(context.Context, int64, repository.StoryAudioUpdate) (int64, error)
	List(context.Context, *repository.ListQuery) (*repository.ListResult[models.Story], error)
	SaveRecording(ctx context.Context, id, voiceID int64, audioFile string, duration float64, actorUserID *int64) (int64, error)
	DeleteRecording(ctx context.Context, id, voiceID int64, actorUserID *int64) (int64, error)
	Recordings(context.Context, int64) ([]models.Recording, error)
	RecordingFile(ctx context.Context, id, voiceID int64) (string, error)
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
	// IfMatch, if not nil, lists the entity tags of which the story must have one.
	IfMatch []string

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

	if endDate.Before(startDate) {
		return 0, dateOrderError("end_date")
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
// including the stored date when only one side of the range changes.
func (s *StoryService) Update(ctx context.Context, id int64, req *UpdateStoryRequest) (*models.Story, error) {
	// A missing or deleted story fails before the request's references.
	if _, err := s.GetByIDForWrite(ctx, id); err != nil {
		return nil, err
	}

	startDate, endDate, err := s.parseDateUpdates(req)
	if err != nil {
		return nil, err
	}

	if req.VoiceID != nil {
		if err := requireReference(ctx, s.voiceRepo.Exists, "Story", "voice_id", *req.VoiceID); err != nil {
			return nil, err
		}
	}

	updates := &repository.StoryUpdate{
		ActorUserID: req.ActorUserID,
		IfMatch:     req.IfMatch,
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

	story, err := s.storyRepo.UpdateAndRead(ctx, id, updates)
	if err != nil {
		if errors.Is(err, repository.ErrStoryHasAudio) {
			return nil, apperrors.Conflict("story.voice_locked", "Story audio was made in its current voice",
				"Upload new audio with voice_id, or regenerate TTS with voice_id and ?force=true")
		}
		if errors.Is(err, repository.ErrStoryDateOrder) {
			// Blame the date the client sent; with both, the end date is out of order.
			if endDate == nil {
				return nil, dateOrderError("start_date")
			}
			return nil, dateOrderError("end_date")
		}
		return nil, apperrors.TranslateRepoErrorWithID("Story", id, apperrors.OpUpdate, err)
	}
	return story, nil
}

func dateOrderError(field string) error {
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
	return story, apperrors.TranslateRepoErrorWithID("Story", id, apperrors.OpQuery, err)
}

// CheckAudioUpload checks that story id is writable and has or is given a
// voice, and returns that voice, which is heard in the upload.
func (s *StoryService) CheckAudioUpload(ctx context.Context, id int64, voiceID *int64) (*int64, error) {
	story, err := s.prepareAudio(ctx, id, voiceID)
	if err != nil {
		return nil, err
	}
	if story.VoiceID == nil {
		return nil, apperrors.Conflict("story.no_voice", "Story has no voice assigned for audio upload",
			"Assign a voice to the story first")
	}
	return story.VoiceID, nil
}

// prepareAudio loads story id for new audio and makes a given voiceID its
// voice, rejecting an unknown one as Update does.
func (s *StoryService) prepareAudio(ctx context.Context, id int64, voiceID *int64) (*models.Story, error) {
	story, err := s.GetByIDForWrite(ctx, id)
	if err != nil || voiceID == nil {
		return story, err
	}
	story.VoiceID = voiceID
	if story.Voice, err = s.voiceRepo.GetByID(ctx, *voiceID); errors.Is(err, repository.ErrNotFound) {
		return nil, unknownReference("voice_id", *voiceID, err)
	}
	return story, apperrors.TranslateRepoError("Story", apperrors.OpQuery, err)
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
func (s *StoryService) SoftDelete(ctx context.Context, id int64, actorUserID *int64, ifMatch []string) error {
	err := s.storyRepo.SoftDelete(ctx, id, actorUserID, ifMatch)
	if err != nil {
		return apperrors.TranslateRepoErrorWithID("Story", id, apperrors.OpDelete, err)
	}

	return nil
}

// Restore restores and updates a story atomically, including its audit events.
// update must be non-nil; an empty update only restores. For a deleted story, a
// deleteEventID that is not its current deletion is a story.delete_event_mismatch conflict.
// ifMatch applies to the story before the restore, not to the update after it.
func (s *StoryService) Restore(ctx context.Context, id int64, update *UpdateStoryRequest, deleteEventID *int64, ifMatch []string) (*models.Story, error) {
	var story *models.Story
	err := inTransaction(ctx, s.txManager, "Story", apperrors.OpUpdate, func(txCtx context.Context) error {
		if err := s.storyRepo.Restore(txCtx, id, update.ActorUserID, deleteEventID, ifMatch); err != nil {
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

// ProcessAudio converts uploaded audio and atomically replaces the published
// file, and the story's voice with a given voiceID. It returns the story's
// revision after the write.
func (s *StoryService) ProcessAudio(ctx context.Context, storyID int64, tempPath string, voiceID, actorUserID *int64) (int64, error) {
	return uploadError(s.publishAudio(ctx, storyID, tempPath, repository.StoryAudioUpdate{
		ActorUserID: actorUserID, Action: models.AuditActionAudio, VoiceID: voiceID,
	}))
}

// uploadError returns the client error for an uploaded file that err shows
// is not usable audio, and revision and err otherwise.
func uploadError(revision int64, err error) (int64, error) {
	// The AudioError message omits its cause, which has ffprobe's message.
	if rejected := rejectedUpload("audio", errors.Unwrap(err)); rejected != nil {
		return 0, rejected
	}
	return revision, err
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

// publishAudio converts audio at tempPath and publishes it as the story audio
// with u, recording u.Action in the story's history, and returns the story's
// revision after it. With u.KeepExisting, audio that arrived during processing
// stays and the new file is dropped.
func (s *StoryService) publishAudio(ctx context.Context, storyID int64, tempPath string, u repository.StoryAudioUpdate) (int64, error) {
	return s.publishTake(ctx, storyID, tempPath, func(txCtx context.Context, duration float64) (string, int64, error) {
		return s.placeStoryAudio(txCtx, storyID, u, duration)
	})
}

// placeStoryAudio records a take of duration seconds as the story audio with
// u and returns the path to publish it at and the story's new revision.
func (s *StoryService) placeStoryAudio(txCtx context.Context, storyID int64, u repository.StoryAudioUpdate, duration float64) (string, int64, error) {
	u.AudioFile, u.DurationSeconds = utils.StoryFilename(storyID), duration
	revision, err := s.storyRepo.UpdateAudio(txCtx, storyID, u)
	return utils.StoryPath(s.config, storyID), revision, err
}

// publishTake converts audio at tempPath and publishes it where place, which
// records the take of duration seconds, says. It returns the revision place
// returned. Cancelling ctx stops the conversion; publication then ignores
// cancellation and is bounded by audioPublishTimeout.
func (s *StoryService) publishTake(ctx context.Context, storyID int64, tempPath string,
	place func(txCtx context.Context, duration float64) (string, int64, error),
) (int64, error) {
	// Every take is published in the processed directory, so a rename onto
	// any of its paths is atomic.
	convertedPath, cleanup, err := utils.ProcessingPath(utils.StoryPath(s.config, storyID), fmt.Sprintf("story_%d", storyID))
	if err != nil {
		return 0, apperrors.Audio("Story", "convert", err)
	}
	defer cleanup()

	duration, err := s.audioSvc.ConvertStoryToWAV(ctx, tempPath, convertedPath)
	if err != nil {
		return 0, apperrors.Audio("Story", "convert", err)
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
	var finalPath string
	published := false
	var revision int64
	err = s.txManager.WithTransaction(publishCtx, func(txCtx context.Context) error {
		var err error
		if finalPath, revision, err = place(txCtx, duration); err != nil {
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
			return 0, audioErr
		}
		if errors.Is(err, repository.ErrStoryHasAudio) {
			return 0, errStoryAudioExists
		}
		if published {
			err = fmt.Errorf("story %d audio published to %s but commit failed: %w", storyID, finalPath, err)
			// Publishing the audio again records it.
			logger.Error("Story audio is live but its database record may be missing",
				"story_id", storyID, "path", finalPath, "error", err)
		}
		return 0, apperrors.TranslateRepoErrorWithID("Story", storyID, apperrors.OpUpdate, err)
	}
	logger.Info("Processed audio for story", "story_id", storyID, "filename", finalPath, "duration_s", duration)
	return revision, nil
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
// It returns the story's revision after the write.
func (s *StoryService) GenerateTTS(ctx context.Context, storyID int64, force bool, voiceID, actorUserID *int64) (int64, error) {
	story, err := s.prepareAudio(ctx, storyID, voiceID)
	if err != nil {
		return 0, err
	}

	if err := validateStoryTTSPrerequisites(story, force); err != nil {
		return 0, err
	}

	settings, err := s.ttsSettingsSvc.Get(ctx)
	if err != nil {
		return 0, err
	}

	processedText, err := s.pronunciationInjector.Apply(ctx, story.Text)
	if err != nil {
		return 0, err
	}

	finalText := composeTTSText(processedText, settings.TTSStylePrefix)
	if err := validateTTSTextLength(finalText); err != nil {
		return 0, err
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
		return 0, translateTTSError(err)
	}

	tempPath, err := utils.WriteTempFile(s.config.Audio.TempPath, bytes.NewReader(audioData), fmt.Sprintf("tts_story_%d_*.opus", storyID))
	if err != nil {
		return 0, apperrors.Audio("Story", "tts_write_temp", err)
	}
	defer func() {
		if err := os.Remove(tempPath); err != nil && !os.IsNotExist(err) {
			logger.Warn("Failed to remove TTS temp file", "path", tempPath, "error", err)
		}
	}()

	revision, err := s.publishAudio(ctx, storyID, tempPath, repository.StoryAudioUpdate{
		ActorUserID: actorUserID, Action: models.AuditActionTTS, KeepExisting: !force, VoiceID: story.VoiceID,
	})
	if err != nil {
		if errors.Is(err, audio.ErrUndecodable) {
			// AudioError omits its cause from Error(); retain ffprobe's message
			// for both the handler's log and the operational alert.
			cause := errors.Unwrap(err)
			s.alertTTSError(ctx, storyID, cause)
			return 0, apperrors.Upstream("TTS", "ElevenLabs", http.StatusBadGateway,
				"ElevenLabs returned audio that could not be decoded; try again", cause)
		}
		if silent, ok := errors.AsType[*audio.SilentError](err); ok {
			// The cause carries the loudness for the handler's Warn log.
			s.alertTTSError(ctx, storyID, silent)
			return 0, apperrors.Upstream("TTS", "ElevenLabs", http.StatusBadGateway,
				"ElevenLabs returned silent audio; try again", silent)
		}
		return 0, err
	}
	for _, key := range []string{ttsAlertKey, ttsCredentialsAlertKey} {
		s.alerts.Resolve(ctx, key, "ElevenLabs TTS recovered", "TTS generation succeeded again.")
	}
	return revision, nil
}

// The ElevenLabs alerts: rejected credentials have their own key, so they
// alert at once even while an alert for other failures is in its cooldown.
const (
	ttsAlertKey            = "tts"
	ttsCredentialsAlertKey = "tts:credentials"
)

// alertTTSError reports an operational TTS failure.
func (s *StoryService) alertTTSError(ctx context.Context, storyID int64, err error) {
	if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	event := notify.Event{
		Key:               ttsAlertKey,
		Summary:           "ElevenLabs TTS is repeatedly unavailable",
		Details:           fmt.Sprintf("Story %d: %v", storyID, err),
		RequiresThreshold: true,
	}
	if apiErr, ok := errors.AsType[*tts.APIError](err); ok {
		switch apiErr.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			event.Key, event.Summary = ttsCredentialsAlertKey, "ElevenLabs credentials are invalid or expired"
			event.RequiresThreshold = false
		case http.StatusNotFound:
			return // A missing voice is user-actionable, not an incident.
		}
	}
	s.alerts.Alert(ctx, event)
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
