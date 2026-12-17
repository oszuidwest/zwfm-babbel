package handlers

import (
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// ListStationVoices returns a paginated list of station-voice relationships.
func (h *Handlers) ListStationVoices(c *gin.Context) {
	params, ok := utils.ParseListQuery(c)
	if !ok {
		return
	}

	result, err := h.stationVoiceSvc.List(c.Request.Context(), &params.ListQuery)
	if err != nil {
		handleServiceError(c, err, "Station-voice relationships")
		return
	}

	utils.PaginatedListResponse(c, params, result)
}

// GetStationVoice returns a station-voice relationship with computed fields
// populated by model hooks.
func (h *Handlers) GetStationVoice(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}

	stationVoice, err := h.stationVoiceSvc.GetByID(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, "Station-voice relationship")
		return
	}

	utils.Success(c, stationVoice)
}

// CreateStationVoice accepts JSON and links a station to a newsreader voice.
func (h *Handlers) CreateStationVoice(c *gin.Context) {
	var req utils.StationVoiceRequest

	if !utils.BindJSON(c, &req) {
		return
	}

	stationVoice := &models.StationVoice{
		StationID: *req.StationID,
		VoiceID:   *req.VoiceID,
	}

	if err := h.stationVoiceSvc.Create(c.Request.Context(), stationVoice); err != nil {
		handleServiceError(c, err, "Station-voice relationship")
		return
	}

	utils.CreatedWithLocation(c, stationVoice.ID, "/api/v1/station-voices", "Station-voice relationship created successfully")
}

// DeleteStationVoice deletes a station-voice relationship with the asset
// slots named in the comma-separated assets query parameter.
func (h *Handlers) DeleteStationVoice(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}
	raw, ok := utils.SingleQueryValue(c, "assets")
	if !ok {
		return
	}
	var slots []string
	if raw != "" {
		slots = strings.Split(raw, ",")
	}
	for _, slot := range slots {
		if !models.AssetSlotPattern.MatchString(slot) {
			utils.ProblemQueryValidation(c, "Invalid query parameter", apperrors.FieldError{
				Field: "assets", Code: apperrors.CodeInvalidFormat, Message: "expected comma-separated asset slot names",
			})
			return
		}
	}

	if err := h.stationVoiceSvc.Delete(c.Request.Context(), id, slots); err != nil {
		handleServiceError(c, err, "Station-voice relationship")
		return
	}

	utils.NoContent(c)
}
