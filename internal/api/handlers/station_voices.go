package handlers

import (
	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/services"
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

	serviceReq := &services.CreateStationVoiceRequest{
		StationID:  *req.StationID,
		VoiceID:    *req.VoiceID,
		MixPoint:   req.MixPoint,
		BedLoop:    req.BedLoop,
		BedFadeOut: req.BedFadeOut,
	}

	stationVoice, err := h.stationVoiceSvc.Create(c.Request.Context(), serviceReq)
	if err != nil {
		handleServiceError(c, err, "Station-voice relationship")
		return
	}

	utils.CreatedWithLocation(c, stationVoice.ID, "/api/v1/station-voices", "Station-voice relationship created successfully")
}

// UpdateStationVoice applies a JSON partial update to a station-voice link.
func (h *Handlers) UpdateStationVoice(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	var req utils.StationVoiceUpdateRequest
	if !utils.BindJSON(c, &req) {
		return
	}

	if !utils.RequireAnyField(c, req) {
		return
	}

	serviceReq := &services.UpdateStationVoiceRequest{
		StationID:  req.StationID,
		VoiceID:    req.VoiceID,
		MixPoint:   req.MixPoint,
		BedLoop:    req.BedLoop,
		BedFadeOut: req.BedFadeOut,
	}

	updated, err := h.stationVoiceSvc.Update(c.Request.Context(), id, serviceReq)
	if err != nil {
		handleServiceError(c, err, "Station-voice relationship")
		return
	}

	utils.Success(c, updated)
}

// DeleteStationVoice deletes a station-voice relationship and its jingle,
// intro and outro files.
func (h *Handlers) DeleteStationVoice(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	if err := h.stationVoiceSvc.Delete(c.Request.Context(), id); err != nil {
		handleServiceError(c, err, "Station-voice relationship")
		return
	}

	utils.NoContent(c)
}

// DeleteStationVoiceSegment removes the intro or outro of a station-voice.
func (h *Handlers) DeleteStationVoiceSegment(c *gin.Context, segment models.Segment) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	if err := h.stationVoiceSvc.DeleteSegment(c.Request.Context(), id, segment); err != nil {
		handleServiceError(c, err, "Station-voice relationship")
		return
	}

	utils.NoContent(c)
}
