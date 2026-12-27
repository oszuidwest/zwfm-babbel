package handlers

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/services"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// ListStories returns a filtered, sorted page of stories.
func (h *Handlers) ListStories(c *gin.Context) {
	params, ok := utils.ParseListQueryWithTrashed(c)
	if !ok {
		return
	}

	result, err := h.storySvc.List(c.Request.Context(), &params.ListQuery)
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	utils.PaginatedListResponse(c, params, result)
}

// GetStory returns a story with its voice and computed audio URL.
func (h *Handlers) GetStory(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}

	story, err := h.storySvc.GetByID(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	storyResponse(c, story)
}

// storyResponse sends story with its ETag, which a later write can send back
// in If-Match.
func storyResponse(c *gin.Context, story *models.Story) {
	c.Header("ETag", models.StoryETag(story.Revision))
	utils.Success(c, story)
}

// storyAudioChanged answers a change to the story audio or a voice's
// recording with the revision it gave the story, as the ETag and in the body,
// since the answer carries no story.
func storyAudioChanged(c *gin.Context, status int, revision int64, message string) {
	c.Header("ETag", models.StoryETag(revision))
	c.JSON(status, StoryAudioResponse{Message: message, Revision: revision})
}

// storyIfMatch reads the If-Match entity tags of a story write. Nil means no
// condition: no header, or "*", which any existing story matches. A header
// without tags, such as an empty one, or with an unquoted tag gets a 422, so
// a client never writes unconditionally by mistake.
func storyIfMatch(c *gin.Context) ([]string, bool) {
	values := c.Request.Header.Values("If-Match")
	header := strings.TrimSpace(strings.Join(values, ","))
	if len(values) == 0 || header == "*" {
		return nil, true
	}
	var tags []string
	for tag := range strings.SplitSeq(header, ",") {
		if tag = strings.TrimSpace(tag); tag == "" {
			continue
		}
		opaque, open := strings.CutPrefix(strings.TrimPrefix(tag, "W/"), `"`)
		opaque, closed := strings.CutSuffix(opaque, `"`)
		if !open || !closed || strings.Contains(opaque, `"`) {
			tags = nil
			break
		}
		tags = append(tags, tag)
	}
	if tags == nil {
		utils.ProblemValidationError(c, "The request contains invalid data", apperrors.FieldError{
			Field: "If-Match", Code: apperrors.CodeInvalidFormat, Message: `must be "*" or a list of entity tags such as "3"`,
		})
		return nil, false
	}
	return tags, true
}

// CreateStory accepts a JSON story payload and persists a scheduled story.
// Missing status defaults to draft and missing weekdays default to every day.
func (h *Handlers) CreateStory(c *gin.Context) {
	var req utils.StoryCreateRequest

	if !utils.BindJSON(c, &req) {
		return
	}

	if req.Status == "" {
		req.Status = string(models.StoryStatusDraft)
	}

	weekdays := models.Weekdays(req.Weekdays) // #nosec G115 - binding limits weekdays to 0-127
	if weekdays == 0 {
		weekdays = models.WeekdaysAll
	}

	svcReq := &services.CreateStoryRequest{
		ActorUserID: actorUserID(c),
		Title:       req.Title,
		Text:        req.Text,
		VoiceID:     req.VoiceID,
		Status:      req.Status,
		StartDate:   req.StartDate,
		EndDate:     req.EndDate,
		Weekdays:    weekdays,
		IsBreaking:  req.IsBreaking,
		Metadata:    req.Metadata,
		ExternalID:  req.ExternalID,
		ExternalURL: req.ExternalURL,
	}

	id, err := h.storySvc.Create(c.Request.Context(), svcReq)
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	utils.CreatedWithLocation(c, id, "/api/v1/stories", "Story created successfully")
}

// UpdateStory applies a JSON partial update to an existing story.
// Empty update objects are rejected before reaching the service layer.
func (h *Handlers) UpdateStory(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}
	ifMatch, ok := storyIfMatch(c)
	if !ok {
		return
	}

	var req utils.StoryUpdateRequest
	if !utils.BindJSON(c, &req) {
		return
	}

	if !utils.RequireAnyField(c, req) {
		return
	}

	updated, err := h.storySvc.Update(c.Request.Context(), id, toStoryUpdateServiceRequest(req, actorUserID(c), ifMatch))
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	storyResponse(c, updated)
}

func toStoryUpdateServiceRequest(req utils.StoryUpdateRequest, actorUserID *int64, ifMatch []string) *services.UpdateStoryRequest {
	var weekdays *models.Weekdays
	if req.Weekdays != nil {
		w := models.Weekdays(*req.Weekdays) // #nosec G115 - binding limits weekdays to 0-127
		weekdays = &w
	}

	return &services.UpdateStoryRequest{
		ActorUserID: actorUserID,
		IfMatch:     ifMatch,
		Title:       req.Title,
		Text:        req.Text,
		VoiceID:     req.VoiceID,
		Status:      req.Status,
		StartDate:   req.StartDate,
		EndDate:     req.EndDate,
		Weekdays:    weekdays,
		IsBreaking:  req.IsBreaking,
		Metadata:    req.Metadata,
	}
}

// DeleteStory soft deletes a story.
func (h *Handlers) DeleteStory(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}
	ifMatch, ok := storyIfMatch(c)
	if !ok {
		return
	}

	if err := h.storySvc.SoftDelete(c.Request.Context(), id, actorUserID(c), ifMatch); err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	utils.NoContent(c)
}

// UpdateStoryStatus changes status or soft deletion. Empty deleted_at restores
// atomically with optional story fields; any other value soft-deletes the story
// and accepts no other fields.
func (h *Handlers) UpdateStoryStatus(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}
	ifMatch, ok := storyIfMatch(c)
	if !ok {
		return
	}

	var req struct {
		utils.StoryUpdateRequest
		DeletedAt *string `json:"deleted_at"`
		// Optional so an explicit null fails instead of restoring unconditionally.
		DeleteEventID utils.Optional[int64] `json:"delete_event_id"`
	}
	if !utils.BindJSON(c, &req) {
		return
	}

	if !utils.RequireAnyField(c, req) {
		return
	}

	if fieldErr := deleteEventIDError(req.DeleteEventID, req.DeletedAt); fieldErr != nil {
		utils.ProblemValidationError(c, "The request contains invalid data", *fieldErr)
		return
	}

	fields := req.StoryUpdateRequest
	statusOnly := fields == utils.StoryUpdateRequest{Status: fields.Status}
	switch {
	case req.DeletedAt == nil && !statusOnly:
		utils.ProblemValidationError(c, "The request contains invalid data", apperrors.FieldError{
			Field:   apperrors.FieldRequest,
			Code:    apperrors.CodeUnsupported,
			Message: "Story fields other than status require deleted_at \"\" (restore); use PUT to update a story",
		})
	case req.DeletedAt == nil:
		updated, err := h.storySvc.Update(c.Request.Context(), id, toStoryUpdateServiceRequest(fields, actorUserID(c), ifMatch))
		if err != nil {
			handleServiceError(c, err, "Story")
			return
		}
		storyResponse(c, updated)
	case *req.DeletedAt == "":
		restored, err := h.storySvc.Restore(c.Request.Context(), id, toStoryUpdateServiceRequest(fields, actorUserID(c), nil), req.DeleteEventID.Value, ifMatch)
		if err != nil {
			handleServiceError(c, err, "Story")
			return
		}
		storyResponse(c, restored)
	case fields != utils.StoryUpdateRequest{}:
		utils.ProblemValidationError(c, "The request contains invalid data", apperrors.FieldError{
			Field:   apperrors.FieldRequest,
			Code:    apperrors.CodeUnsupported,
			Message: "A soft delete cannot be combined with other fields",
		})
	default:
		if err := h.storySvc.SoftDelete(c.Request.Context(), id, actorUserID(c), ifMatch); err != nil {
			handleServiceError(c, err, "Story")
			return
		}
		utils.NoContent(c)
	}
}

// deleteEventIDError rejects a delete_event_id that is null, below 1 or sent without a restore.
func deleteEventIDError(id utils.Optional[int64], deletedAt *string) *apperrors.FieldError {
	switch {
	case !id.Set:
		return nil
	case id.Value == nil || *id.Value < 1:
		return &apperrors.FieldError{Field: "delete_event_id", Code: apperrors.CodeOutOfRange, Message: "must be at least 1"}
	case deletedAt == nil || *deletedAt != "":
		return &apperrors.FieldError{Field: "delete_event_id", Code: apperrors.CodeUnsupported, Message: "delete_event_id requires deleted_at \"\" (restore)"}
	}
	return nil
}

// GenerateStoryTTS generates audio for a story using text-to-speech.
// Pass ?force=true to overwrite existing audio.
func (h *Handlers) GenerateStoryTTS(c *gin.Context) {
	if !h.requireTTSEnabled(c) {
		return
	}

	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	force := false
	raw, ok := utils.SingleQueryValue(c, "force")
	if !ok {
		return
	}
	if _, present := c.GetQuery("force"); present {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			utils.ProblemQueryValidation(c, "Invalid query parameter", apperrors.FieldError{
				Field: "force", Code: apperrors.CodeInvalidFormat, Message: fmt.Sprintf("expected boolean, got %q", raw),
			})
			return
		}
		force = parsed
	}

	voiceID, ok := optionalVoiceID(c)
	if !ok {
		return
	}
	revision, err := h.storySvc.GenerateTTS(c.Request.Context(), id, force, voiceID, actorUserID(c))
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}

	storyAudioChanged(c, http.StatusCreated, revision, "TTS audio generated successfully")
}

// optionalVoiceID reads the voice_id query parameter that sets the voice with new audio.
func optionalVoiceID(c *gin.Context) (*int64, bool) {
	raw, ok := utils.SingleQueryValue(c, "voice_id")
	if _, present := c.GetQuery("voice_id"); !ok || !present {
		return nil, ok
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id < 1 {
		utils.ProblemQueryValidation(c, "Invalid query parameter",
			apperrors.FieldError{Field: "voice_id", Code: apperrors.CodeInvalidFormat, Message: "must be a positive integer"})
		return nil, false
	}
	return &id, true
}
