// Package handlers provides HTTP request handlers for all API endpoints.
package handlers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/go-sql-driver/mysql"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/auth"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/services"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// HandlersDeps groups dependencies resolved during router setup.
type HandlersDeps struct {
	AudioRepo             repository.AudioRepository
	Config                *config.Config
	BulletinSvc           *services.BulletinService
	BulletinJobSvc        *services.BulletinJobService
	StorySvc              *services.StoryService
	StationSvc            *services.StationService
	VoiceSvc              *services.VoiceService
	UserSvc               *services.UserService
	StationVoiceSvc       *services.StationVoiceService
	AssetSvc              *services.AssetService
	TTSSettingsSvc        *services.TTSSettingsService
	PronunciationRulesSvc *services.PronunciationRulesService
	TTSEnabled            bool
}

// Handlers owns shared dependencies used by endpoint methods.
type Handlers struct {
	audioRepo             repository.AudioRepository
	config                *config.Config
	bulletinSvc           *services.BulletinService
	bulletinJobSvc        *services.BulletinJobService
	storySvc              *services.StoryService
	stationSvc            *services.StationService
	voiceSvc              *services.VoiceService
	userSvc               *services.UserService
	stationVoiceSvc       *services.StationVoiceService
	assetSvc              *services.AssetService
	ttsSettingsSvc        *services.TTSSettingsService
	pronunciationRulesSvc pronunciationRulesService
	ttsEnabled            bool
}

// NewHandlers creates endpoint handlers from resolved dependencies.
func NewHandlers(deps HandlersDeps) *Handlers {
	return &Handlers{
		audioRepo:             deps.AudioRepo,
		config:                deps.Config,
		bulletinSvc:           deps.BulletinSvc,
		bulletinJobSvc:        deps.BulletinJobSvc,
		storySvc:              deps.StorySvc,
		stationSvc:            deps.StationSvc,
		voiceSvc:              deps.VoiceSvc,
		userSvc:               deps.UserSvc,
		stationVoiceSvc:       deps.StationVoiceSvc,
		assetSvc:              deps.AssetSvc,
		ttsSettingsSvc:        deps.TTSSettingsSvc,
		pronunciationRulesSvc: deps.PronunciationRulesSvc,
		ttsEnabled:            deps.TTSEnabled,
	}
}

// requireExists writes an error response and returns false if the lookup fails
// or finds no resource with this ID.
func requireExists(c *gin.Context, resource string, id int64, exists func(context.Context, int64) (bool, error)) bool {
	found, err := exists(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, resource)
		return false
	}
	if !found {
		utils.ProblemNotFound(c, resource)
		return false
	}
	return true
}

// handleServiceError maps domain errors to RFC 9457 Problem Details responses.
func handleServiceError(c *gin.Context, err error, fallbackResource string) {
	// Timeouts take precedence over wrapped domain errors.
	if errors.Is(err, context.DeadlineExceeded) {
		logRequestTimeout(c, err, fallbackResource)
		utils.ProblemExtended(c, http.StatusGatewayTimeout,
			fmt.Sprintf("%s operation timed out", fallbackResource),
			apperrors.CodeTimeout,
			"The request took too long. Please try again.",
		)
		return
	}

	// A client that went away cancels the request context, and the database
	// driver then returns context.Canceled. That is not a server failure. An
	// expired request deadline is not a disconnect, so it keeps the handling
	// below.
	if errors.Is(err, context.Canceled) && errors.Is(c.Request.Context().Err(), context.Canceled) {
		logError(fallbackResource, "client_canceled", err)
		c.AbortWithStatus(utils.StatusClientClosedRequest)
		return
	}

	if handleQueryShapeError(c, err) {
		return
	}

	if notFound, ok := errors.AsType[*apperrors.NotFoundError](err); ok {
		logError(notFound.Resource, "not_found", err)
		utils.ProblemExtended(c, http.StatusNotFound,
			notFound.Error(),
			strings.ToLower(notFound.Resource)+".not_found",
			"Check that the ID exists and you have access",
		)
		return
	}

	if duplicate, ok := errors.AsType[*apperrors.DuplicateError](err); ok {
		logErrorWithCause(duplicate.Resource, "duplicate", err, duplicate.Unwrap())
		hint := "Use a different value"
		if duplicate.Field != "" {
			hint = fmt.Sprintf("Use a different %s or update the existing %s",
				duplicate.Field, strings.ToLower(duplicate.Resource))
		}
		utils.ProblemExtended(c, http.StatusConflict,
			duplicate.Error(),
			strings.ToLower(duplicate.Resource)+".duplicate",
			hint,
		)
		return
	}

	if modified, ok := errors.AsType[*apperrors.ModifiedError](err); ok {
		logError(modified.Resource, "modified", err)
		utils.ProblemExtended(c, http.StatusPreconditionFailed,
			modified.Error(),
			strings.ToLower(modified.Resource)+".modified",
			fmt.Sprintf("Read the %s again and send its current ETag in If-Match", strings.ToLower(modified.Resource)),
		)
		return
	}

	if dependency, ok := errors.AsType[*apperrors.DependencyError](err); ok {
		logErrorWithCause(dependency.Resource, "has_dependencies", err, dependency.Unwrap())
		utils.ProblemExtended(c, http.StatusConflict,
			dependency.Error(),
			strings.ToLower(dependency.Resource)+".has_dependencies",
			fmt.Sprintf("Delete or reassign the associated %s first", dependency.Dependency),
		)
		return
	}

	if validation, ok := errors.AsType[*apperrors.ValidationError](err); ok {
		logErrorWithCause(strings.ToLower(fallbackResource), "validation_failed", err, validation.Unwrap())
		utils.ProblemValidationError(c, "The request contains invalid data", validation.Errors...)
		return
	}

	if conflict, ok := errors.AsType[*apperrors.ConflictError](err); ok {
		logErrorWithCause(strings.ToLower(fallbackResource), conflictType(conflict.Code), err, conflict.Unwrap())
		utils.ProblemExtended(c, http.StatusConflict, conflict.Message, conflict.Code, conflict.Hint)
		return
	}

	if handleAvailabilityError(c, err) {
		return
	}

	if handleAudioError(c, err) {
		return
	}

	if dbError, ok := errors.AsType[*apperrors.DatabaseError](err); ok {
		logErrorWithCause(dbError.Resource, "database_error", err, dbError.Unwrap())
		utils.ProblemExtended(c, http.StatusInternalServerError,
			"An internal error occurred",
			"internal.database_error",
			"Please try again later",
		)
		return
	}

	logger.Error("Unhandled error", "resource", fallbackResource, "error", err)
	utils.ProblemExtended(c, http.StatusInternalServerError,
		fmt.Sprintf("Failed to process %s", fallbackResource),
		"internal.unknown_error",
		"Please try again later or contact support",
	)
}

func logRequestTimeout(c *gin.Context, err error, resource string) {
	cause := errors.Unwrap(err)
	if cause == nil {
		cause = err
	}
	if dbError, ok := errors.AsType[*apperrors.DatabaseError](err); ok {
		resource, cause = dbError.Resource, dbError.Unwrap()
	}
	logger.Error("Request timeout", "resource", resource, "error_type", "timeout",
		"route", utils.RouteKey(c), "error", err, "cause", cause)
}

// handleAudioError reports whether it wrote an audio error response.
func handleAudioError(c *gin.Context, err error) bool {
	if audioError, ok := errors.AsType[*apperrors.AudioError](err); ok {
		logErrorWithCause(audioError.Resource, "audio_failed", err, audioError.Unwrap())
		utils.ProblemExtended(c, http.StatusInternalServerError,
			"Audio processing failed",
			apperrors.CodeAudioProcessingFailed,
			"Please try again later or contact support",
		)
		return true
	}
	return false
}

func handleQueryShapeError(c *gin.Context, err error) bool {
	var invalid apperrors.FieldError
	if unknownField, ok := errors.AsType[*repository.UnknownFieldError](err); ok {
		invalid = apperrors.FieldError{Field: unknownField.Key, Code: apperrors.CodeUnknownField, Message: unknownField.Error()}
	} else if invalidFilter, ok := errors.AsType[*repository.InvalidFilterError](err); ok {
		invalid = apperrors.FieldError{Field: invalidFilter.Key, Code: invalidFilter.Code, Message: invalidFilter.Reason}
	} else {
		return false
	}
	utils.ProblemQueryValidation(c, "Invalid query parameter", invalid)
	return true
}

func handleAvailabilityError(c *gin.Context, err error) bool {
	if deleted, ok := errors.AsType[*repository.StoryDeletedError](err); ok {
		logError("Story", "deleted", err)
		problem := utils.NewExtendedProblem(http.StatusGone, deleted.Error(), "story.deleted",
			"Restore the story with PATCH {\"deleted_at\":\"\"}, optionally with the fields to update")
		problem.DeletedAt = &deleted.DeletedAt
		utils.SendProblem(c, problem)
		return true
	}

	if rateLimited, ok := errors.AsType[*apperrors.RateLimitedError](err); ok {
		logErrorWithCause(rateLimited.Resource, "rate_limited", err, rateLimited.Unwrap())
		if rateLimited.RetryAfter != "" {
			c.Header("Retry-After", rateLimited.RetryAfter)
		}
		utils.ProblemExtended(
			c,
			http.StatusTooManyRequests,
			rateLimited.Error(),
			strings.ToLower(rateLimited.Resource)+".rate_limited",
			"Retry the request later",
		)
		return true
	}

	if upstream, ok := errors.AsType[*apperrors.UpstreamError](err); ok {
		logErrorWithCause(upstream.Resource, "upstream_failed", err, upstream.Unwrap())
		utils.ProblemExtended(
			c,
			cmp.Or(upstream.Status, http.StatusBadGateway),
			upstream.Error(),
			strings.ToLower(upstream.Resource)+".upstream_failed",
			cmp.Or(upstream.Hint, "Please try again later"),
		)
		return true
	}

	// ER_LOCK_DEADLOCK (1213) and ER_LOCK_WAIT_TIMEOUT (1205): the database is busy.
	if mysqlErr, ok := errors.AsType[*mysql.MySQLError](err); ok && (mysqlErr.Number == 1213 || mysqlErr.Number == 1205) {
		logErrorWithCause("database", "database_busy", err, mysqlErr)
		utils.ProblemExtended(c, http.StatusServiceUnavailable,
			"The database is busy", "internal.database_busy", "Check the current state, then try again")
		return true
	}

	if ni, ok := errors.AsType[*apperrors.NotInitializedError](err); ok {
		logErrorWithCause(ni.Resource, "not_initialized", err, ni.Unwrap())
		utils.ProblemExtended(
			c,
			http.StatusServiceUnavailable,
			ni.Error(),
			cmp.Or(ni.Code, strings.ToLower(ni.Resource)+".not_initialized"),
			ni.Hint,
		)
		return true
	}

	return false
}

// requireTTSEnabled reports whether TTS is configured, writing a 501 response if not.
func (h *Handlers) requireTTSEnabled(c *gin.Context) bool {
	if h.ttsEnabled {
		return true
	}
	utils.ProblemExtended(
		c,
		http.StatusNotImplemented,
		"Text-to-speech is not configured",
		"tts.not_configured",
		"Set BABBEL_ELEVENLABS_API_KEY to enable TTS",
	)
	return false
}

// logError logs a service error with structured fields for filtering, at the
// level errorLevel picks for errorType.
func logError(resource, errorType string, err error) {
	logErrorWithCause(resource, errorType, err, nil)
}

// logErrorWithCause logs like logError and adds the underlying cause.
func logErrorWithCause(resource, errorType string, err error, cause error) {
	fields := map[string]any{
		"resource":   resource,
		"error_type": errorType,
	}
	if cause != nil {
		fields["cause"] = cause.Error()
	}
	logger.WithFields(fields).Log(context.Background(), errorLevel(errorType), err.Error())
}

// conflictType is the error_type of a conflict with code: a shortage of
// stories is an operational signal, unlike other conflicts.
func conflictType(code string) string {
	if code == apperrors.CodeBulletinNoStories || code == apperrors.CodeBulletinInsufficientStories {
		return "shortage"
	}
	return "conflict"
}

// errorLevel classifies a handleServiceError error_type, so that only server
// failures log at Error.
func errorLevel(errorType string) slog.Level {
	switch errorType {
	case "not_found", "duplicate", "has_dependencies", "modified", "validation_failed", "conflict", "deleted", "client_canceled":
		// Client errors and disconnects: the response tells the client what
		// to fix, or nobody reads it, and the access log records the status.
		return slog.LevelDebug
	case "rate_limited", "upstream_failed", "shortage", "database_busy":
		// Operational signals: repeated occurrences may need operator attention.
		return slog.LevelWarn
	default:
		// Server failures (database_error, audio_failed, and not_initialized
		// for a missing migration or seed row) and any unclassified type.
		return slog.LevelError
	}
}

// actorUserID returns the authenticated user to attribute a change to, or nil.
func actorUserID(c *gin.Context) *int64 {
	if id, ok := auth.UserID(c); ok {
		return &id
	}
	return nil
}
