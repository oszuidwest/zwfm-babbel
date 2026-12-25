package handlers

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// GenerateBulletin queues durable asynchronous bulletin generation.
func (h *Handlers) GenerateBulletin(c *gin.Context) {
	if !acceptsJSON(strings.Join(c.Request.Header.Values("Accept"), ",")) {
		utils.ProblemNotAcceptable(c, "Bulletin generation returns application/json; fetch audio from the bulletin audio URL")
		return
	}

	stationID, ok := utils.IDParam(c)
	if !ok {
		return
	}

	// Bulletins are always generated for today, so the body takes no members.
	var req struct{}
	if !utils.BindOptionalJSON(c, &req) {
		return
	}

	if !h.requireStation(c, stationID) {
		return
	}

	job, err := h.bulletinJobSvc.Enqueue(c.Request.Context(), stationID)
	if err != nil {
		handleServiceError(c, err, "Bulletin job")
		return
	}

	utils.AcceptedWithLocation(c, job.ID, "/api/v1/bulletin-jobs", job)
}

// GetBulletinJob returns a bulletin generation job's status.
func (h *Handlers) GetBulletinJob(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}
	job, err := h.bulletinJobSvc.GetByID(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, "Bulletin job")
		return
	}
	utils.Success(c, job)
}

func acceptsJSON(header string) bool {
	if header == "" {
		return true
	}

	bestSpecificity := -1
	acceptable := false
	for mediaRange := range strings.SplitSeq(header, ",") {
		mediaType, params, err := mime.ParseMediaType(strings.TrimSpace(mediaRange))
		if err != nil {
			continue
		}

		specificity := slices.Index([]string{"*/*", "application/*", gin.MIMEJSON}, mediaType)
		if specificity < 0 {
			continue
		}

		quality := 1.0
		if value, ok := params["q"]; ok {
			quality, ok = parseQuality(value)
			if !ok {
				continue
			}
		}

		if mediaType == gin.MIMEJSON && quality > 0 {
			return true
		}
		if specificity < bestSpecificity {
			continue
		}
		if specificity > bestSpecificity {
			bestSpecificity = specificity
			acceptable = false
		}
		acceptable = acceptable || quality > 0
	}

	return acceptable
}

func parseQuality(value string) (float64, bool) {
	switch value {
	case "0":
		return 0, true
	case "1":
		return 1, true
	}

	integer, fraction, found := strings.Cut(value, ".")
	if !found || len(fraction) > 3 || (integer != "0" && integer != "1") {
		return 0, false
	}
	for _, digit := range fraction {
		if digit < '0' || digit > '9' || (integer == "1" && digit != '0') {
			return 0, false
		}
	}

	quality, err := strconv.ParseFloat(value, 64)
	return quality, err == nil
}

// requireStation writes an error response and returns false if lookup fails or the station is absent.
func (h *Handlers) requireStation(c *gin.Context, stationID int64) bool {
	exists, err := h.stationSvc.Exists(c.Request.Context(), stationID)
	if err != nil {
		handleServiceError(c, err, "Station")
		return false
	}
	if !exists {
		utils.ProblemNotFound(c, "Station")
		return false
	}
	return true
}

var (
	errUnverifiedDelivery = errors.New("audio delivery could not be verified")
	// errAudioRead marks a delivery that broke on reading the file, not on
	// writing to the client.
	errAudioRead = errors.New("audio file read failed")
)

// serveAudioFile serves a download with range and conditional request support.
// It handles the response and returns file access or delivery errors, including
// errUnverifiedDelivery when the writer does not support flushing or a partial
// response carried no audio. A failed read or seek of the file wins over any
// other outcome and is returned as errAudioRead.
func serveAudioFile(c *gin.Context, file *os.File, info os.FileInfo, filename string, bulletinID int64, cached bool) (err error) {
	w := newRangeProblemWriter(c, info.Size())
	c.Header("Content-Description", "File Transfer")
	c.Header("Content-Transfer-Encoding", "binary")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
	c.Header("Content-Type", "audio/wav")
	c.Header("X-Bulletin-Id", strconv.FormatInt(bulletinID, 10))
	c.Header("X-Bulletin-Cached", strconv.FormatBool(cached))
	reader := &audioReadTracker{source: file, size: info.Size()}
	defer func() {
		if readErr := reader.failure(); readErr != nil {
			err = fmt.Errorf("%w: %w", errAudioRead, readErr)
		}
	}()
	http.ServeContent(w, c.Request, filename, info.ModTime(), reader)
	if w.Status() == http.StatusRequestedRangeNotSatisfiable {
		return nil
	}
	c.Writer.WriteHeaderNow()
	// Flush exposes write errors hidden by ServeContent and Gin.
	var raw http.ResponseWriter = c.Writer
	if u, ok := raw.(interface{ Unwrap() http.ResponseWriter }); ok {
		raw = u.Unwrap()
	}
	flushErr := http.NewResponseController(raw).Flush()
	if errors.Is(flushErr, http.ErrNotSupported) {
		flushErr = errUnverifiedDelivery // An incomplete read below takes precedence.
	} else if flushErr != nil {
		return flushErr
	}
	// Detect incomplete deliveries hidden by ServeContent.
	if c.Request.Method != http.MethodHead {
		if length, err := strconv.ParseInt(c.Writer.Header().Get("Content-Length"), 10, 64); err == nil && int64(c.Writer.Size()) != length {
			return io.ErrUnexpectedEOF
		}
		if w.Status() == http.StatusPartialContent && !reader.readAudio() {
			return errUnverifiedDelivery
		}
	}
	return flushErr
}

// GetBulletinStories returns a paginated list of stories in a bulletin.
func (h *Handlers) GetBulletinStories(c *gin.Context) {
	bulletinID, ok := utils.IDParam(c)
	if !ok {
		return
	}
	limit, offset, ok := utils.ParsePaginationOnly(c)
	if !ok {
		return
	}

	stories, total, err := h.bulletinSvc.GetBulletinStories(c.Request.Context(), bulletinID, limit, offset)
	if err != nil {
		handleServiceError(c, err, "Bulletin")
		return
	}
	// Any story proves that the bulletin exists.
	if total == 0 {
		exists, err := h.bulletinSvc.Exists(c.Request.Context(), bulletinID)
		if err != nil {
			handleServiceError(c, err, "Bulletin")
			return
		}
		if !exists {
			utils.ProblemNotFound(c, "Bulletin")
			return
		}
	}

	utils.PaginatedResponse(c, stories, total, limit, offset)
}

// GetStationBulletins returns a paginated list of a station's bulletins.
func (h *Handlers) GetStationBulletins(c *gin.Context) {
	stationID, ok := utils.IDParam(c)
	if !ok {
		return
	}

	if _, present := c.GetQuery("latest"); present {
		utils.ProblemQueryValidation(c, "Use /stations/{id}/bulletins/latest for a single bulletin", apperrors.FieldError{
			Field: "latest", Code: apperrors.CodeUnsupported, Message: "parameter is no longer supported on the list endpoint",
		})
		return
	}

	params, ok := utils.ParseListQuery(c)
	if !ok {
		return
	}
	if !h.requireStation(c, stationID) {
		return
	}

	result, err := h.bulletinSvc.GetStationBulletins(c.Request.Context(), stationID, &params.ListQuery)
	if err != nil {
		handleServiceError(c, err, "Bulletin")
		return
	}

	utils.PaginatedListResponse(c, params, result)
}

// GetLatestStationBulletin returns the most recently generated bulletin.
func (h *Handlers) GetLatestStationBulletin(c *gin.Context) {
	stationID, ok := utils.IDParam(c)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}

	if !h.requireStation(c, stationID) {
		return
	}

	bulletin, err := h.bulletinSvc.GetLatest(c.Request.Context(), stationID, nil)
	if err != nil {
		handleServiceError(c, err, "Bulletin")
		return
	}

	c.Header("X-Cache", "HIT")
	c.Header("Age", strconv.Itoa(int(time.Since(bulletin.CreatedAt).Seconds())))
	utils.Success(c, bulletin)
}

// ListBulletins returns a paginated list of bulletins.
func (h *Handlers) ListBulletins(c *gin.Context) {
	params, ok := utils.ParseListQuery(c)
	if !ok {
		return
	}

	result, err := h.bulletinSvc.List(c.Request.Context(), &params.ListQuery)
	if err != nil {
		handleServiceError(c, err, "Bulletin")
		return
	}

	utils.PaginatedListResponse(c, params, result)
}

// GetBulletin returns a bulletin by ID.
func (h *Handlers) GetBulletin(c *gin.Context) {
	id, ok := utils.IDParam(c)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}

	bulletin, err := h.bulletinSvc.GetByID(c.Request.Context(), id)
	if err != nil {
		handleServiceError(c, err, "Bulletin")
		return
	}

	utils.Success(c, bulletin)
}

// GetStoryBulletinHistory returns bulletins containing a story.
// An unknown story returns 404.
func (h *Handlers) GetStoryBulletinHistory(c *gin.Context) {
	storyID, ok := utils.IDParam(c)
	if !ok {
		return
	}
	params, ok := utils.ParseListQuery(c)
	if !ok {
		return
	}

	exists, err := h.storySvc.Exists(c.Request.Context(), storyID)
	if err != nil {
		handleServiceError(c, err, "Story")
		return
	}
	if !exists {
		utils.ProblemNotFound(c, "Story")
		return
	}

	result, err := h.bulletinSvc.GetStoryBulletinHistory(c.Request.Context(), storyID, &params.ListQuery)
	if err != nil {
		handleServiceError(c, err, "Bulletin")
		return
	}

	utils.PaginatedListResponse(c, params, result)
}

// GetBulletinAudio serves a bulletin's audio file.
func (h *Handlers) GetBulletinAudio(c *gin.Context) {
	h.ServeAudio(c, AudioConfig{
		TableName:  "bulletins",
		FilePrefix: "bulletin",
		FromOutput: true,
	})
}
