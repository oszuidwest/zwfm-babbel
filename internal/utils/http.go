// Package utils provides shared helpers for HTTP handlers, database access,
// and query parsing.
package utils

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-playground/validator/v10"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
	"gorm.io/datatypes"
)

const maxJSONRequestBodyBytes int64 = 1 << 20

// IDParam parses the positive integer id path parameter. On failure it writes
// a 422 naming the id parameter and returns false.
func IDParam(c *gin.Context) (int64, bool) {
	raw := c.Param("id")
	id, err := strconv.ParseInt(raw, 10, 64)
	if err == nil && id > 0 {
		return id, true
	}
	fe := apperrors.FieldError{Field: "id", Code: apperrors.CodeOutOfRange, Message: "must be a positive integer"}
	switch {
	case errors.Is(err, strconv.ErrRange):
		fe.Message = "must be a positive 64-bit integer"
	case err != nil:
		fe.Code, fe.Message = apperrors.CodeInvalidFormat, fmt.Sprintf("expected integer, got %q", raw)
	}
	ProblemValidationError(c, "Invalid path parameter", fe)
	return 0, false
}

const maxAudioUploadBytes = 100 * 1024 * 1024

// maxAudioUploadParts is ReadForm's default part limit; NextPart has none.
const maxAudioUploadParts = 1000

var audioUploadExtensions = []string{".wav", ".mp3", ".m4a", ".aac", ".ogg", ".flac", ".opus"}

// SaveAudioUpload stores the multipart file in field at a temporary path. On
// failure it writes the response and returns false: 413 above 100 MB, 400 for
// a body that is not multipart form data, 422 for a missing file or an
// unsupported extension, 408 when the body exceeds the read deadline, and 500
// when the file cannot be stored.
func SaveAudioUpload(c *gin.Context, tempDir, field, prefix string) (tempPath string, cleanup func() error, ok bool) {
	tempPath, _, cleanup, ok = SaveAudioUploadWithFields(c, tempDir, field, prefix)
	return tempPath, cleanup, ok
}

// maxUploadFieldBytes caps a text field read by SaveAudioUploadWithFields.
const maxUploadFieldBytes = 64

// SaveAudioUploadWithFields is SaveAudioUpload that also returns the first
// value of each text field in names that the form sends. A longer value than
// 64 bytes is a 400.
func SaveAudioUploadWithFields(c *gin.Context, tempDir, field, prefix string, names ...string) (tempPath string,
	values map[string]string, cleanup func() error, ok bool,
) {
	// Allow form overhead around a file at the size limit.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAudioUploadBytes+1<<20)
	// MultipartReader also accepts multipart/mixed, which FormFile rejected.
	if mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type")); err != nil || mediaType != binding.MIMEMultipartPOSTForm {
		problemAudioUpload(c, http.ErrNotMultipart)
		return "", nil, nil, false
	}
	reader, err := c.Request.MultipartReader()
	if err != nil {
		problemAudioUpload(c, err)
		return "", nil, nil, false
	}

	values = map[string]string{}
	tempPath, cleanup, ok = saveAudioUploadParts(c, reader, tempDir, field, prefix, func(part *multipart.Part) error {
		_, seen := values[part.FormName()]
		if part.FileName() != "" || seen || !slices.Contains(names, part.FormName()) {
			return nil
		}
		value, err := io.ReadAll(io.LimitReader(part, maxUploadFieldBytes+1))
		if len(value) > maxUploadFieldBytes {
			return fmt.Errorf("field %s is longer than %d bytes", part.FormName(), maxUploadFieldBytes)
		}
		values[part.FormName()] = string(value)
		return err
	})
	return tempPath, values, cleanup, ok
}

// saveAudioUploadParts stores the first file in field and passes every part
// to readField.
func saveAudioUploadParts(c *gin.Context, reader *multipart.Reader, tempDir, field, prefix string,
	readField func(*multipart.Part) error,
) (tempPath string, cleanup func() error, ok bool) {
	var storedPath, ext string
	var found, tooLarge bool
	defer func() {
		if !ok && storedPath != "" {
			_ = removeTempFile(storedPath)
		}
	}()

	// Read the whole body as FormFile did, so read errors and the part limit
	// take precedence over the missing-file, size and extension checks.
	for parts := 0; ; parts++ {
		part, err := nextAudioPart(reader, parts)
		if err == io.EOF { //nolint:errorlint // Only an unwrapped EOF marks a complete multipart body.
			break
		}
		// Keep the first file for field, as FormFile did.
		if err == nil && !found && part.FormName() == field && part.FileName() != "" {
			found = true
			ext = strings.ToLower(filepath.Ext(part.FileName()))
			storedPath, tooLarge, err = readAudioPart(part, tempDir, prefix, ext)
		}
		if err == nil {
			err = readField(part)
		}
		if err == nil {
			// Discard other parts and the rest of an oversized file here:
			// NextPart would too, but Part.Close drops read errors.
			_, err = io.Copy(io.Discard, part)
		}
		if err != nil {
			problemAudioUpload(c, err)
			return "", nil, false
		}
	}

	switch {
	case !found:
		ProblemValidationError(c, "The request contains invalid data", apperrors.FieldError{
			Field: field, Code: apperrors.CodeRequired, Message: "file is required",
		})
	case tooLarge:
		ProblemPayloadTooLarge(c)
	case storedPath == "": // Only an unsupported extension leaves no stored file.
		ProblemValidationError(c, "The request contains invalid data", apperrors.FieldError{
			Field:   field,
			Code:    apperrors.CodeUnsupported,
			Message: fmt.Sprintf("unsupported file type %q; use one of %s", ext, strings.Join(audioUploadExtensions, ", ")),
		})
	default:
		return storedPath, func() error { return removeTempFile(storedPath) }, true
	}
	return "", nil, false
}

// nextAudioPart is reader.NextPart with the part limit FormFile applied
// through multipart.Reader.ReadForm; parts counts the parts already read.
func nextAudioPart(reader *multipart.Reader, parts int) (*multipart.Part, error) {
	part, err := reader.NextPart()
	if err == nil && parts == maxAudioUploadParts {
		return nil, multipart.ErrMessageTooLarge
	}
	return part, err
}

// readAudioPart reads part up to one byte past maxAudioUploadBytes and reports
// whether it is larger than that. It stores the file only for a supported ext,
// the only part of the client filename that reaches the temp file name.
func readAudioPart(part io.Reader, tempDir, prefix, ext string) (path string, tooLarge bool, err error) {
	limited := &io.LimitedReader{R: part, N: maxAudioUploadBytes + 1}
	if slices.Contains(audioUploadExtensions, ext) {
		// CreateTemp gives each upload its own file; the extension helps
		// FFmpeg detect the format.
		path, err = WriteTempFile(tempDir, limited, prefix+"_*"+ext)
	} else {
		_, err = io.Copy(io.Discard, limited)
	}
	return path, limited.N == 0, err
}

func removeTempFile(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		logger.Warn("Failed to remove temp file", "path", path, "error", err)
		return err
	}
	return nil
}

func problemAudioUpload(c *gin.Context, err error) {
	_, storageFailure := errors.AsType[*fs.PathError](err)
	switch _, tooLarge := errors.AsType[*http.MaxBytesError](err); {
	case tooLarge:
		ProblemPayloadTooLarge(c)
	case errors.Is(err, os.ErrDeadlineExceeded):
		// Mirrors auth.ctxKeyUserID: auth imports utils, so auth.UserID is unavailable here.
		userID, _ := c.Get("user_id")
		logger.Warn("Audio upload timed out", "route", RouteKey(c), "user_id", userID)
		ProblemRequestTimeout(c)
	case storageFailure:
		logger.Error("Failed to store uploaded audio", "route", RouteKey(c), "error", err)
		ProblemInternalServer(c, "Failed to store the uploaded file")
	default:
		ProblemBadRequestValidationError(c, "Request body is not valid multipart form data", apperrors.FieldError{
			Field: apperrors.FieldRequest, Code: apperrors.CodeInvalidFormat, Message: err.Error(),
		})
	}
}

// WriteTempFile copies r to a new file in the owned temp directory and removes
// partial output on failure.
func WriteTempFile(dir string, r io.Reader, pattern string) (string, error) {
	if dir == "" {
		return "", &fs.PathError{Op: "create", Path: dir, Err: errors.New("temporary audio directory is not configured")}
	}
	out, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(out, r)
	if err = errors.Join(err, out.Close()); err != nil {
		if rmErr := os.Remove(out.Name()); rmErr != nil {
			logger.Warn("Failed to remove partial temp file", "path", out.Name(), "error", rmErr)
		}
		return "", err
	}
	return out.Name(), nil
}

// StationRequest is the JSON body for creating or replacing radio station
// settings. Pointers distinguish omitted fields from explicit zeros: a missing
// MaxStoriesPerBlock is required, a missing PauseSeconds falls back to the
// default pause.
type StationRequest struct {
	Name               string   `json:"name" binding:"required,notblank,max=255"`
	MaxStoriesPerBlock *int     `json:"max_stories_per_block" binding:"required,gte=1,lte=50"`
	PauseSeconds       *float64 `json:"pause_seconds" binding:"omitempty,gte=0,lte=60"`
}

// VoiceRequest is the JSON body for creating a newsreader voice. The service
// validates the ElevenLabs voice ID format.
type VoiceRequest struct {
	Name              string  `json:"name" binding:"required,notblank,max=255"`
	ElevenLabsVoiceID *string `json:"elevenlabs_voice_id"`
}

// VoiceUpdateRequest is the JSON body for partial voice updates.
// Name is omitted to skip updates; ElevenLabsVoiceID accepts JSON null to clear.
type VoiceUpdateRequest struct {
	Name              *string          `json:"name" binding:"omitempty,notblank,max=255"`
	ElevenLabsVoiceID Optional[string] `json:"elevenlabs_voice_id"`
}

// StationVoiceRequest is the JSON body for linking a station to a voice.
// Pointer IDs distinguish a missing ID from an explicit 0.
type StationVoiceRequest struct {
	StationID  *int64  `json:"station_id" binding:"required,min=1"`
	VoiceID    *int64  `json:"voice_id" binding:"required,min=1"`
	MixPoint   float64 `json:"mix_point" binding:"gte=0,lte=300"`
	BedLoop    bool    `json:"bed_loop"`
	BedFadeOut float64 `json:"bed_fade_out" binding:"gte=0,lte=30"`
}

// StationVoiceUpdateRequest is the JSON body for partial station-voice updates.
type StationVoiceUpdateRequest struct {
	StationID  *int64   `json:"station_id,omitempty" binding:"omitempty,min=1"`
	VoiceID    *int64   `json:"voice_id,omitempty" binding:"omitempty,min=1"`
	MixPoint   *float64 `json:"mix_point,omitempty" binding:"omitempty,gte=0,lte=300"`
	BedLoop    *bool    `json:"bed_loop,omitempty"`
	BedFadeOut *float64 `json:"bed_fade_out,omitempty" binding:"omitempty,gte=0,lte=30"`
}

// UserCreateRequest is the JSON body for creating local user accounts. The
// service applies the password policy.
type UserCreateRequest struct {
	Username string             `json:"username" binding:"required,min=3,max=100,alphanum"`
	FullName string             `json:"full_name" binding:"required,notblank,max=255"`
	Password string             `json:"password" binding:"required"`
	Email    *string            `json:"email" binding:"omitempty,email,max=255"`
	Role     string             `json:"role" binding:"required,oneof=admin editor viewer"`
	Metadata *datatypes.JSONMap `json:"metadata,omitempty"`
}

// UserUpdateRequest is the JSON body for partial account updates. Nil fields
// are left unchanged; an empty email clears the stored address.
type UserUpdateRequest struct {
	Username  *string            `json:"username" binding:"omitempty,min=3,max=100,alphanum"`
	FullName  *string            `json:"full_name" binding:"omitempty,notblank,max=255"`
	Email     *string            `json:"email" binding:"omitempty,max=255,email|eq="`
	Password  *string            `json:"password"`
	Role      *string            `json:"role" binding:"omitempty,oneof=admin editor viewer"`
	Metadata  *datatypes.JSONMap `json:"metadata,omitempty"`
	Suspended *bool              `json:"suspended"`
}

// StoryCreateRequest is the JSON body for creating scheduled news stories.
type StoryCreateRequest struct {
	Title     string `json:"title" binding:"required,notblank,max=500"`
	Text      string `json:"text" binding:"required,notblank"`
	VoiceID   *int64 `json:"voice_id" binding:"omitempty,min=1"`
	Status    string `json:"status" binding:"omitempty,oneof=draft active expired"`
	StartDate string `json:"start_date" binding:"required,dateformat"`
	EndDate   string `json:"end_date" binding:"required,dateformat"`
	// Weekdays is a models.Weekdays bitmask; 0 or omitted is stored as 127 (every day).
	Weekdays int `json:"weekdays" binding:"gte=0,lte=127"`
	// IsBreaking prioritizes the story for bulletin inclusion.
	IsBreaking  bool               `json:"is_breaking"`
	Metadata    *datatypes.JSONMap `json:"metadata,omitempty"`
	ExternalID  *string            `json:"external_id" binding:"omitempty,notblank,maxbytes=100"`
	ExternalURL *string            `json:"external_url" binding:"omitempty,http_url,maxbytes=500"`
}

// NormalizeText decodes HTML entities in text fields to plain Unicode.
func (r *StoryCreateRequest) NormalizeText() {
	r.Title = html.UnescapeString(r.Title)
	r.Text = html.UnescapeString(r.Text)
}

// StoryUpdateRequest is the JSON body for partial story updates.
type StoryUpdateRequest struct {
	Title     *string `json:"title" binding:"omitempty,notblank,max=500"`
	Text      *string `json:"text" binding:"omitempty,notblank"`
	VoiceID   *int64  `json:"voice_id" binding:"omitempty,min=1"`
	Status    *string `json:"status" binding:"omitempty,oneof=draft active expired"`
	StartDate *string `json:"start_date" binding:"omitempty,dateformat"`
	EndDate   *string `json:"end_date" binding:"omitempty,dateformat"`
	// Weekdays is a models.Weekdays bitmask; 0 selects no days, omission leaves it unchanged.
	Weekdays *int `json:"weekdays" binding:"omitempty,gte=0,lte=127"`
	// IsBreaking prioritizes the story for bulletin inclusion.
	IsBreaking *bool              `json:"is_breaking"`
	Metadata   *datatypes.JSONMap `json:"metadata,omitempty"`
}

// PronunciationRuleUpdateRequest describes one inline-IPA rule. Pointer booleans
// distinguish omitted values from false; validation preserves indexed field errors.
type PronunciationRuleUpdateRequest struct {
	StringToReplace string `json:"string_to_replace"`
	IPA             string `json:"ipa"`
	CaseSensitive   *bool  `json:"case_sensitive,omitempty"`
	WordBoundaries  *bool  `json:"word_boundaries,omitempty"`
}

// PronunciationRulesUpdateRequest is the JSON body for replacing the full
// inline-IPA rule set. An empty Rules array clears the table.
type PronunciationRulesUpdateRequest struct {
	Rules []PronunciationRuleUpdateRequest `json:"rules" binding:"required"`
}

// TTSSettingsUpdateRequest is a partial update to the global TTS settings.
type TTSSettingsUpdateRequest struct {
	Stability              *float64        `json:"stability"`
	ApplyTextNormalization *string         `json:"apply_text_normalization"`
	Seed                   Optional[int64] `json:"seed"`
	TTSStylePrefix         *string         `json:"tts_style_prefix"`
}

// NormalizeText decodes HTML entities in text fields to plain Unicode.
func (r *StoryUpdateRequest) NormalizeText() {
	if r.Title != nil {
		normalized := html.UnescapeString(*r.Title)
		r.Title = &normalized
	}
	if r.Text != nil {
		normalized := html.UnescapeString(*r.Text)
		r.Text = &normalized
	}
}

type textNormalizer interface {
	NormalizeText()
}

// RequireAnyField responds with HTTP 422 and returns false when the partial
// update request req sets no field.
func RequireAnyField[T comparable](c *gin.Context, req T) bool {
	var zero T
	if req != zero {
		return true
	}
	ProblemValidationError(c, "The request contains invalid data", apperrors.FieldError{
		Field:   apperrors.FieldRequest,
		Code:    apperrors.CodeEmptyUpdate,
		Message: "At least one field must be provided",
	})
	return false
}

// BindJSON decodes a required JSON object body into req, rejecting unknown
// members, then normalizes text fields and validates binding tags. On failure
// it writes the response and returns false: 413 for an oversized body, 400 for
// a body that is not a valid JSON document for req, and 422 for rejected values.
func BindJSON(c *gin.Context, req any) bool {
	return bindJSON(c, req, false)
}

// BindOptionalJSON is [BindJSON] for endpoints that also accept an empty body.
func BindOptionalJSON(c *gin.Context, req any) bool {
	return bindJSON(c, req, true)
}

func bindJSON(c *gin.Context, req any, optional bool) bool {
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, maxJSONRequestBodyBytes))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			ProblemPayloadTooLarge(c)
			return false
		}
		problemInvalidJSON(c, apperrors.FieldError{Field: apperrors.FieldRequest, Code: apperrors.CodeInvalidJSON, Message: "request body could not be read"})
		return false
	}

	body = bytes.Trim(body, " \t\r\n")
	switch {
	case len(body) == 0 && optional:
	case len(body) == 0:
		problemInvalidJSON(c, apperrors.FieldError{Field: apperrors.FieldRequest, Code: apperrors.CodeRequired, Message: "request body is required"})
		return false
	case body[0] != '{':
		problemInvalidJSON(c, apperrors.FieldError{Field: apperrors.FieldRequest, Code: apperrors.CodeInvalidType, Message: "request body must be a JSON object"})
		return false
	default:
		if err := jsonv2.Unmarshal(body, req, jsonv2.RejectUnknownMembers(true)); err != nil {
			fe := decodeFieldError(err)
			if fe.Code == apperrors.CodeOutOfRange {
				ProblemValidationError(c, "The request contains invalid data", fe)
			} else {
				problemInvalidJSON(c, fe)
			}
			return false
		}
	}

	if n, ok := req.(textNormalizer); ok {
		n.NormalizeText()
	}

	if err := binding.Validator.ValidateStruct(req); err != nil {
		ProblemValidationError(c, "The request contains invalid data", convertValidationErrors(err)...)
		return false
	}
	return true
}

func problemInvalidJSON(c *gin.Context, fe apperrors.FieldError) {
	ProblemBadRequestValidationError(c, "Request body is not valid JSON for this endpoint", fe)
}

// decodeFieldError classifies a JSON decoding error at the JSON path where it
// occurred.
func decodeFieldError(err error) apperrors.FieldError {
	if semantic, ok := errors.AsType[*jsonv2.SemanticError](err); ok {
		field := jsonPath(semantic.JSONPointer)
		if errors.Is(err, strconv.ErrRange) {
			return apperrors.FieldError{Field: field, Code: apperrors.CodeOutOfRange, Message: "number is out of range"}
		}
		if errors.Is(err, jsonv2.ErrUnknownName) {
			return apperrors.FieldError{Field: field, Code: apperrors.CodeUnknownField, Message: "unknown field"}
		}
		goType := semantic.GoType
		// Legacy custom unmarshalers may report their inner type in a v1 error.
		if inner, ok := errors.AsType[*json.UnmarshalTypeError](semantic.Err); ok {
			goType = inner.Type
		}
		return apperrors.FieldError{
			Field:   field,
			Code:    apperrors.CodeInvalidType,
			Message: fmt.Sprintf("expected %s", expectedJSONType(goType)),
		}
	}
	if syntactic, ok := errors.AsType[*jsontext.SyntacticError](err); ok && errors.Is(err, jsontext.ErrDuplicateName) {
		return apperrors.FieldError{Field: jsonPath(syntactic.JSONPointer), Code: apperrors.CodeDuplicate, Message: "duplicate field"}
	}
	return apperrors.FieldError{Field: apperrors.FieldRequest, Code: apperrors.CodeInvalidJSON, Message: err.Error()}
}

// jsonPath renders a JSON Pointer as a field path such as "rules[0].ipa".
// Numeric tokens use brackets, including numeric keys inside metadata objects.
func jsonPath(pointer jsontext.Pointer) string {
	var b strings.Builder
	for token := range pointer.Tokens() {
		if _, err := strconv.Atoi(token); err == nil {
			b.WriteString("[" + token + "]")
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(token)
	}
	if b.Len() == 0 {
		return apperrors.FieldRequest
	}
	return b.String()
}

func expectedJSONType(t reflect.Type) string {
	if t == nil {
		return "value"
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Bool:
		return "boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "integer"
	case reflect.Float32, reflect.Float64:
		return "number"
	case reflect.String:
		return "string"
	case reflect.Slice, reflect.Array:
		return "array"
	case reflect.Map, reflect.Struct:
		return "object"
	default:
		return t.String()
	}
}

func convertValidationErrors(err error) []apperrors.FieldError {
	validationErrors, ok := errors.AsType[validator.ValidationErrors](err)
	if !ok {
		logger.Error("Unexpected request validation error", "error", err)
		return []apperrors.FieldError{{
			Field:   apperrors.FieldRequest,
			Code:    apperrors.CodeInvalidFormat,
			Message: "Invalid request",
		}}
	}

	errs := make([]apperrors.FieldError, 0, len(validationErrors))
	for _, e := range validationErrors {
		code, message := describeValidationError(e)
		errs = append(errs, apperrors.FieldError{Field: validationPath(e), Code: code, Message: message})
	}
	return errs
}

// validationPath drops the root struct name from the validator namespace,
// which InitializeValidators builds from JSON names.
func validationPath(e validator.FieldError) string {
	if _, path, ok := strings.Cut(e.Namespace(), "."); ok {
		return path
	}
	return e.Field()
}

func describeValidationError(e validator.FieldError) (code, message string) {
	param := e.Param()
	isNumber := e.Kind() >= reflect.Int && e.Kind() <= reflect.Float64
	switch e.Tag() {
	case "required":
		return apperrors.CodeRequired, "is required"
	case "notblank":
		return apperrors.CodeBlank, "cannot be empty or whitespace only"
	case "min":
		if isNumber {
			return apperrors.CodeOutOfRange, "must be at least " + param
		}
		return apperrors.CodeTooShort, "must be at least " + param + " characters"
	case "max":
		if isNumber {
			return apperrors.CodeOutOfRange, "must be at most " + param
		}
		return apperrors.CodeTooLong, "must be at most " + param + " characters"
	case "maxbytes":
		return apperrors.CodeTooLong, "must be at most " + param + " bytes"
	case "gte":
		return apperrors.CodeOutOfRange, "must be at least " + param
	case "lte":
		return apperrors.CodeOutOfRange, "must be at most " + param
	case "oneof":
		return apperrors.CodeInvalidChoice, "must be one of: " + strings.ReplaceAll(param, " ", ", ")
	case "email", "email|eq=":
		return apperrors.CodeInvalidFormat, "must be a valid email address"
	case "alphanum":
		return apperrors.CodeInvalidFormat, "can only contain letters and numbers"
	case "dateformat":
		return apperrors.CodeInvalidFormat, "must be in YYYY-MM-DD format"
	default:
		return apperrors.CodeInvalidFormat, "failed validation (" + e.Tag() + ")"
	}
}
