// Package apperrors provides domain-level error definitions for the Babbel API.
package apperrors

import (
	"fmt"
	"strings"
)

// NotFoundError indicates the requested resource does not exist.
type NotFoundError struct {
	Resource string
	ID       *int64
	cause    error
}

// Error formats the missing resource for domain logs and problem details.
func (e *NotFoundError) Error() string {
	if e.ID != nil {
		return fmt.Sprintf("%s with id %d not found", e.Resource, *e.ID)
	}
	return fmt.Sprintf("%s not found", e.Resource)
}

// Unwrap exposes the captured repository or upstream cause for errors.Is/As.
func (e *NotFoundError) Unwrap() error { return e.cause }

// NotFoundWithID creates a NotFoundError for the given resource and ID.
func NotFoundWithID(resource string, id int64) *NotFoundError {
	return &NotFoundError{Resource: resource, ID: &id}
}

// NotFoundWithCause creates a NotFoundError with an underlying cause.
func NotFoundWithCause(resource string, cause error) *NotFoundError {
	return &NotFoundError{Resource: resource, cause: cause}
}

// DuplicateError indicates a unique constraint violation.
type DuplicateError struct {
	Resource string
	Field    string
	Value    string
	cause    error
}

// Error formats the duplicate resource and field for problem details.
func (e *DuplicateError) Error() string {
	if e.Value != "" {
		return fmt.Sprintf("%s with %s '%s' already exists", e.Resource, e.Field, e.Value)
	}
	if e.Field != "" {
		return fmt.Sprintf("%s with duplicate %s already exists", e.Resource, e.Field)
	}
	return fmt.Sprintf("%s already exists", e.Resource)
}

// Unwrap exposes the captured uniqueness-violation cause for errors.Is/As.
func (e *DuplicateError) Unwrap() error { return e.cause }

// Duplicate creates a DuplicateError for the given resource, field, and value.
func Duplicate(resource, field, value string) *DuplicateError {
	return &DuplicateError{Resource: resource, Field: field, Value: value}
}

// DuplicateWithCause creates a DuplicateError with an underlying cause.
func DuplicateWithCause(resource, field, value string, cause error) *DuplicateError {
	return &DuplicateError{Resource: resource, Field: field, Value: value, cause: cause}
}

// DependencyError indicates the resource cannot be deleted due to dependencies.
type DependencyError struct {
	Resource   string
	Dependency string
	// Hint tells the client what it can do about the dependency.
	Hint  string
	cause error
}

// Error formats the dependency that blocks deletion.
func (e *DependencyError) Error() string {
	return fmt.Sprintf("cannot delete %s: has associated %s", e.Resource, e.Dependency)
}

// Unwrap exposes the captured dependency-check cause for errors.Is/As.
func (e *DependencyError) Unwrap() error { return e.cause }

// DependencyWithCause creates a DependencyError with an underlying cause.
func DependencyWithCause(resource, dependency, hint string, cause error) *DependencyError {
	return &DependencyError{Resource: resource, Dependency: dependency, Hint: hint, cause: cause}
}

// Field-error codes identify why a request value was rejected. The list is
// closed: clients may branch on these values.
const (
	CodeRequired      = "required"
	CodeBlank         = "blank"
	CodeTooShort      = "too_short"
	CodeTooLong       = "too_long"
	CodeOutOfRange    = "out_of_range"
	CodeInvalidFormat = "invalid_format"
	CodeInvalidChoice = "invalid_choice"
	CodeInvalidType   = "invalid_type"
	CodeInvalidJSON   = "invalid_json"
	CodeUnknownField  = "unknown_field"
	CodeNotFound      = "not_found"
	CodeDateOrder     = "date_order"
	CodeEmptyUpdate   = "empty_update"
	CodeDuplicate     = "duplicate"
	CodeUnsupported   = "unsupported"
	CodeSilentAudio   = "silent_audio"
	CodeUndecodable   = "undecodable_audio"
)

// FieldRequest labels errors about the request body as a whole.
const FieldRequest = "request"

// FieldError identifies one rejected request value by its public name: a JSON
// path such as "rules[0].ipa", a query parameter key, the path parameter "id",
// a multipart field name, or FieldRequest.
type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ValidationError reports well-formed request content that the API rejects.
type ValidationError struct {
	Errors []FieldError
	cause  error
}

// Error joins the field errors for logs.
func (e *ValidationError) Error() string {
	parts := make([]string, len(e.Errors))
	for i, fe := range e.Errors {
		parts[i] = fe.Field + ": " + fe.Message
	}
	return strings.Join(parts, "; ")
}

// Unwrap exposes the captured validation cause for errors.Is/As.
func (e *ValidationError) Unwrap() error { return e.cause }

// Invalid creates a ValidationError for one field.
func Invalid(field, code, message string) *ValidationError {
	return &ValidationError{Errors: []FieldError{{Field: field, Code: code, Message: message}}}
}

// InvalidWithCause creates a ValidationError for one field with an underlying cause.
func InvalidWithCause(field, code, message string, cause error) *ValidationError {
	return &ValidationError{Errors: []FieldError{{Field: field, Code: code, Message: message}}, cause: cause}
}

// ConflictError reports a request that conflicts with the current server state,
// such as a missing prerequisite on the target resource.
type ConflictError struct {
	Code    string
	Message string
	Hint    string
	cause   error
}

// Error returns the client-facing conflict message.
func (e *ConflictError) Error() string { return e.Message }

// Unwrap exposes the captured conflict cause for errors.Is/As.
func (e *ConflictError) Unwrap() error { return e.cause }

// Conflict creates a ConflictError with a problem code such as "story.no_text".
func Conflict(code, message, hint string) *ConflictError {
	return &ConflictError{Code: code, Message: message, Hint: hint}
}

// ConflictWithCause creates a ConflictError with an underlying cause.
func ConflictWithCause(code, message, hint string, cause error) *ConflictError {
	return &ConflictError{Code: code, Message: message, Hint: hint, cause: cause}
}

// ModifiedError reports a conditional write whose If-Match names no current
// revision of the resource: it changed since the client read it.
type ModifiedError struct {
	Resource string
	cause    error
}

// Error describes the changed resource for problem details.
func (e *ModifiedError) Error() string {
	return fmt.Sprintf("%s has changed since the version in If-Match", e.Resource)
}

// Unwrap exposes the captured repository cause for errors.Is/As.
func (e *ModifiedError) Unwrap() error { return e.cause }

// NotInitializedError indicates a required singleton resource is not initialized.
type NotInitializedError struct {
	Resource string
	Code     string
	Detail   string
	Hint     string
	cause    error
}

// Error formats the missing setup prerequisite for problem details.
func (e *NotInitializedError) Error() string {
	if e.Detail != "" {
		return e.Detail
	}
	return fmt.Sprintf("%s not initialized", e.Resource)
}

// Unwrap exposes the captured initialization cause for errors.Is/As.
func (e *NotInitializedError) Unwrap() error { return e.cause }

// MissingTableHint is the hint for a missing table. Babbel creates every table
// when it starts, so a missing one was removed afterwards.
const MissingTableHint = "restore the table from the database backup"

// NotInitialized creates a NotInitializedError for a missing setup prerequisite.
func NotInitialized(resource, hint string, cause error) *NotInitializedError {
	return &NotInitializedError{Resource: resource, Hint: hint, cause: cause}
}

// NotInitializedWithCode creates a NotInitializedError with a specific problem code and detail.
func NotInitializedWithCode(resource, code, detail, hint string, cause error) *NotInitializedError {
	return &NotInitializedError{
		Resource: resource,
		Code:     code,
		Detail:   detail,
		Hint:     hint,
		cause:    cause,
	}
}

// RateLimitedError indicates an upstream or internal rate limit.
type RateLimitedError struct {
	Resource   string
	RetryAfter string
	cause      error
}

// Error formats the rate-limited resource for retryable problem details.
func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("%s rate limited", e.Resource)
}

// Unwrap exposes the captured rate-limit cause for errors.Is/As.
func (e *RateLimitedError) Unwrap() error { return e.cause }

// RateLimited creates a RateLimitedError.
func RateLimited(resource, retryAfter string, cause error) *RateLimitedError {
	return &RateLimitedError{Resource: resource, RetryAfter: retryAfter, cause: cause}
}

// UpstreamError indicates a dependency service failed or rejected service credentials.
type UpstreamError struct {
	Resource string
	Service  string
	Status   int
	Hint     string
	cause    error
}

// Error formats the failed upstream dependency without exposing raw response
// bodies.
func (e *UpstreamError) Error() string {
	if e.Service != "" {
		return fmt.Sprintf("%s upstream %s failed", e.Resource, e.Service)
	}
	return fmt.Sprintf("%s upstream failed", e.Resource)
}

// Unwrap exposes the captured upstream cause for errors.Is/As.
func (e *UpstreamError) Unwrap() error { return e.cause }

// Upstream creates an UpstreamError.
func Upstream(resource, service string, status int, hint string, cause error) *UpstreamError {
	return &UpstreamError{
		Resource: resource,
		Service:  service,
		Status:   status,
		Hint:     hint,
		cause:    cause,
	}
}

// DatabaseError indicates an unexpected database error (internal).
type DatabaseError struct {
	Resource  string
	Operation string
	cause     error
}

// Error formats the failed database operation without exposing driver details.
func (e *DatabaseError) Error() string {
	return fmt.Sprintf("database error during %s %s", e.Operation, e.Resource)
}

// Unwrap exposes the captured database cause for errors.Is/As.
func (e *DatabaseError) Unwrap() error { return e.cause }

// Database creates a DatabaseError for the given resource and operation.
func Database(resource, operation string, cause error) *DatabaseError {
	return &DatabaseError{Resource: resource, Operation: operation, cause: cause}
}

// AudioError indicates audio processing failure.
type AudioError struct {
	Resource  string
	Operation string
	cause     error
}

// Error formats the failed audio operation for domain error translation.
func (e *AudioError) Error() string {
	return fmt.Sprintf("audio %s failed for %s", e.Operation, e.Resource)
}

// Unwrap exposes the captured audio-processing cause for errors.Is/As.
func (e *AudioError) Unwrap() error { return e.cause }

// Audio creates an AudioError for the given resource and operation.
func Audio(resource, operation string, cause error) *AudioError {
	return &AudioError{Resource: resource, Operation: operation, cause: cause}
}

// Stable client-facing failure codes shared by the HTTP problem mapping
// (handleServiceError) and the asynchronous bulletin job worker.
const (
	CodeBulletinNoStories           = "bulletin.no_stories"
	CodeBulletinInsufficientStories = "bulletin.insufficient_stories"
	CodeBulletinNoFormat            = "bulletin.no_format"
	CodeBulletinMissingAsset        = "bulletin.missing_asset"
	CodeBulletinInvalidTiming       = "bulletin.invalid_timing"
	CodeTimeout                     = "internal.timeout"
	CodeAudioProcessingFailed       = "audio.processing_failed"
	CodeGenerationFailed            = "internal.generation_failed"
	CodeRetriesExhausted            = "internal.retries_exhausted"
)

// Shortage is the conflict of a selection with fewer playable stories than
// the station format has story blocks: bulletin.no_stories without playable
// stories and bulletin.insufficient_stories otherwise. The message gives both
// counts, for example "2 playable stories for 3 story blocks".
func Shortage(playable, required int) *ConflictError {
	code, hint := CodeBulletinInsufficientStories, "Add playable stories, or remove story blocks from the station format"
	if playable == 0 {
		code, hint = CodeBulletinNoStories, "Add playable stories for this station"
	}
	return Conflict(code, fmt.Sprintf("%d playable stories for %d story blocks", playable, required), hint)
}

// NoFormat is the conflict of a station without a bulletin format.
func NoFormat(stationID int64) *ConflictError {
	return Conflict(CodeBulletinNoFormat, fmt.Sprintf("station %d has no bulletin format", stationID),
		"Set the station's format with PUT /stations/{id}/format")
}

// MissingAsset is the conflict of a format asset that is missing at
// generation or of another kind; detail names the slot and its owner.
func MissingAsset(detail string) *ConflictError {
	return Conflict(CodeBulletinMissingAsset, detail, "Upload the asset, or change the station's format")
}

// InvalidTiming is the conflict of a format that does not fit its audio;
// detail says why.
func InvalidTiming(detail string) *ConflictError {
	return Conflict(CodeBulletinInvalidTiming, detail, "Change the station's format, or the bed asset's loop cues")
}
