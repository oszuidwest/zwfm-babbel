package handlers

import (
	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// ListStations returns a paginated list of all radio stations.
func (h *Handlers) ListStations(c *gin.Context) {
	params, ok := utils.ParseListQuery(c)
	if !ok {
		return
	}

	result, err := h.stationSvc.List(c.Request.Context(), &params.ListQuery)
	if err != nil {
		handleServiceError(c, err, "Station")
		return
	}

	utils.PaginatedListResponse(c, params, result)
}

// GetStation returns a single radio station by ID.
func (h *Handlers) GetStation(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}

	station, err := h.stationSvc.GetByID(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, "Station")
		return
	}

	utils.Success(c, station)
}

// CreateStation accepts a JSON station payload and persists a radio station.
func (h *Handlers) CreateStation(c *gin.Context) {
	var req utils.StationRequest
	if !utils.BindJSON(c, &req) {
		return
	}

	station, err := h.stationSvc.Create(c.Request.Context(), req.Name, req.MixVoices)
	if err != nil {
		handleServiceError(c, err, "Station")
		return
	}

	utils.CreatedWithLocation(c, station.ID, "/api/v1/stations", "Station created successfully")
}

// UpdateStation renames a station and sets whether its bulletins mix voices.
func (h *Handlers) UpdateStation(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	var req utils.StationRequest
	if !utils.BindJSON(c, &req) {
		return
	}

	updated, err := h.stationSvc.Update(c.Request.Context(), id, req.Name, req.MixVoices)
	if err != nil {
		handleServiceError(c, err, "Station")
		return
	}
	utils.Success(c, updated)
}

// DeleteStation removes a radio station.
func (h *Handlers) DeleteStation(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	err := h.stationSvc.Delete(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, "Station")
		return
	}

	h.bulletinSvc.ForgetStation(c.Request.Context(), id)
	utils.NoContent(c)
}

// GetStationFormat returns a station's bulletin format, null until one is set.
func (h *Handlers) GetStationFormat(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}

	format, err := h.stationSvc.GetFormat(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, "Station")
		return
	}
	utils.Success(c, gin.H{"format": format})
}

// SetStationFormat replaces a station's bulletin format whole.
func (h *Handlers) SetStationFormat(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	var format models.Format
	if !utils.BindJSON(c, &format) {
		return
	}

	if err := h.stationSvc.SetFormat(c.Request.Context(), id, &format); err != nil {
		handleServiceError(c, err, "Station")
		return
	}
	utils.Success(c, gin.H{"format": format})
}

// GetStationRoster returns the voice that reads a station's bulletins per
// weekday.
func (h *Handlers) GetStationRoster(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}

	entries, err := h.stationSvc.GetRoster(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, "Station")
		return
	}
	utils.Success(c, gin.H{"weekdays": entries})
}

// SetStationRoster replaces a station's voice roster whole.
func (h *Handlers) SetStationRoster(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok {
		return
	}

	var req utils.RosterRequest
	if !utils.BindJSON(c, &req) {
		return
	}
	entries := make([]models.RosterEntry, len(req.Weekdays))
	for i, entry := range req.Weekdays {
		entries[i] = models.RosterEntry{Weekday: *entry.Weekday, VoiceID: *entry.VoiceID}
	}

	entries, err := h.stationSvc.ReplaceRoster(c.Request.Context(), id, entries)
	if err != nil {
		handleServiceError(c, err, "Station")
		return
	}
	utils.Success(c, gin.H{"weekdays": entries})
}
