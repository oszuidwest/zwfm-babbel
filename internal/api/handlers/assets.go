package handlers

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/services"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// assetCueFields are the optional multipart fields of an asset upload.
var assetCueFields = []string{"mix_point", "loop_start", "loop_end", "fade_seconds"}

// assetParams parses the owner id and, with slot, the slot path parameter.
// On failure it writes a 422 and returns false.
func assetParams(c *gin.Context, slot bool) (int64, string, bool) {
	id, ok := utils.IDParam(c)
	if !ok || !slot {
		return id, "", ok
	}
	name := c.Param("slot")
	if !models.AssetSlotPattern.MatchString(name) {
		utils.ProblemValidationError(c, "Invalid path parameter", apperrors.FieldError{
			Field: "slot", Code: apperrors.CodeInvalidFormat,
			Message: "must start with a lowercase letter and hold at most 64 lowercase letters, digits and underscores",
		})
		return 0, "", false
	}
	return id, name, true
}

// withAudioURL sets the audio URL of asset of the owner id in scope.
func withAudioURL(asset *models.Asset, scope models.AssetScope, id int64) {
	asset.AudioURL = models.AssetAudioURL(scope, id, asset.Slot)
}

// ListAssets returns every asset of a station or station-voice.
func (h *Handlers) ListAssets(c *gin.Context, scope models.AssetScope) {
	id, _, ok := assetParams(c, false)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}
	assets, err := h.assetSvc.List(c.Request.Context(), scope, id)
	if err != nil {
		handleServiceError(c, err, "Asset")
		return
	}
	for i := range assets {
		withAudioURL(&assets[i], scope, id)
	}
	utils.Success(c, gin.H{"data": assets})
}

// GetAsset returns one asset of a station or station-voice.
func (h *Handlers) GetAsset(c *gin.Context, scope models.AssetScope) {
	id, slot, ok := assetParams(c, true)
	if !ok || !utils.RejectQueryParams(c) {
		return
	}
	asset, err := h.assetSvc.Get(c.Request.Context(), scope, id, slot)
	if err != nil {
		handleServiceError(c, err, "Asset")
		return
	}
	withAudioURL(asset, scope, id)
	utils.Success(c, asset)
}

// UploadAsset creates or replaces an asset from the multipart fields audio,
// kind and the optional cues. It answers 201 for a new asset and 200 for a
// replaced one.
func (h *Handlers) UploadAsset(c *gin.Context, scope models.AssetScope) {
	id, slot, ok := assetParams(c, true)
	if !ok {
		return
	}
	if err := h.assetSvc.RequireOwner(c.Request.Context(), scope, id); err != nil {
		handleServiceError(c, err, "Asset")
		return
	}

	tempPath, values, cleanup, ok := utils.SaveAudioUploadWithFields(c, h.config.Audio.TempPath, "audio",
		fmt.Sprintf("asset_%s_%d_%s", scope, id, slot), append([]string{"kind"}, assetCueFields...)...)
	if !ok {
		return
	}
	defer cleanup() //nolint:errcheck // removeTempFile logs a failure.

	upload, ok := assetUpload(c, values)
	if !ok {
		return
	}
	asset, created, err := h.assetSvc.Upload(c.Request.Context(), scope, id, slot, upload, tempPath)
	if err != nil {
		handleServiceError(c, err, "Asset")
		return
	}
	withAudioURL(asset, scope, id)
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	c.JSON(status, asset)
}

// assetUpload reads the kind and cues of an upload. An empty cue is unset. On
// a cue that is not a number it writes a 422 and returns false.
func assetUpload(c *gin.Context, values map[string]string) (services.AssetUpload, bool) {
	upload := services.AssetUpload{Kind: models.AssetKind(values["kind"])}
	targets := []**float64{&upload.MixPoint, &upload.LoopStart, &upload.LoopEnd, &upload.FadeSeconds}
	var errs []apperrors.FieldError
	for i, field := range assetCueFields {
		raw := values[field]
		if raw == "" {
			continue
		}
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			errs = append(errs, apperrors.FieldError{Field: field, Code: apperrors.CodeInvalidFormat,
				Message: fmt.Sprintf("expected a number of seconds, got %q", raw)})
			continue
		}
		*targets[i] = &value
	}
	if len(errs) > 0 {
		utils.ProblemValidationError(c, "The request contains invalid data", errs...)
		return upload, false
	}
	return upload, true
}

// DeleteAsset removes an asset and its file.
func (h *Handlers) DeleteAsset(c *gin.Context, scope models.AssetScope) {
	id, slot, ok := assetParams(c, true)
	if !ok {
		return
	}
	if err := h.assetSvc.Delete(c.Request.Context(), scope, id, slot); err != nil {
		handleServiceError(c, err, "Asset")
		return
	}
	utils.NoContent(c)
}

// ServeAssetAudio streams the audio of an asset, with Range support.
func (h *Handlers) ServeAssetAudio(c *gin.Context, scope models.AssetScope) {
	id, slot, ok := assetParams(c, true)
	if !ok {
		return
	}
	asset, err := h.assetSvc.Get(c.Request.Context(), scope, id, slot)
	if err != nil {
		handleServiceError(c, err, "Audio file")
		return
	}
	serveStoredAudio(c, string(scope)+"_assets", id, h.assetSvc.Path(asset), fmt.Sprintf("%s_%d_%s.wav", scope, id, slot))
}
