package services

import (
	"cmp"
	"fmt"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// assetOwners holds the IDs the asset scopes resolve on.
type assetOwners struct{ station, stationVoice int64 }

func (o assetOwners) id(scope models.AssetScope) int64 {
	if scope == models.AssetScopeStationVoice {
		return o.stationVoice
	}
	return o.station
}

// name gives slot and its owner, as in `"opener" of station 3`.
func (o assetOwners) name(scope models.AssetScope, slot string) string {
	return fmt.Sprintf("%q of %s %d", slot, scope.Owner().Name, o.id(scope))
}

// assetResolver returns the asset in slot of the owner in scope, or
// nil when there is none.
type assetResolver func(scope models.AssetScope, slot string) (*models.Asset, error)

// buildPlan fills the format's story blocks from left to right with the story
// files in playback order and resolves its asset references with resolve, on
// the owners. A missing optional asset drops its block, or the bed, before
// offsets are applied; a missing required one, an asset of the wrong kind or a
// bed without the mix point it needs fails with bulletin.missing_asset.
func buildPlan(
	format *models.Format, stories []string, resolve assetResolver, owners assetOwners,
) (audio.Plan, error) {
	assets := planAssets{resolve, owners}
	var plan audio.Plan
	first, last := 0, -1 // indices in the surviving blocks
	for _, e := range format.Elements {
		if format.Bed != nil && e.ID == format.Bed.First {
			first = len(plan.Blocks)
		}
		var story string
		if e.Type == models.ElementStory {
			story, stories = stories[0], stories[1:]
		}
		block, err := assets.block(e, story)
		if err != nil {
			return audio.Plan{}, err
		}
		if block != nil {
			block.Offset = e.Offset
			plan.Blocks = append(plan.Blocks, *block)
		}
		if format.Bed != nil && e.ID == format.Bed.Last {
			last = len(plan.Blocks) - 1
		}
	}

	// An empty anchor range is dry, whatever the bed's asset.
	if last < first {
		return plan, nil
	}
	bed, err := assets.bed(format.Bed, first, last)
	if err != nil {
		return audio.Plan{}, err
	}
	plan.Bed = bed
	return plan, nil
}

// planAssets resolves format references to the bulletin's assets.
type planAssets struct {
	find   assetResolver
	owners assetOwners
}

// block returns the block of e, which plays story when it is a story block,
// or nil when a missing optional asset skips it.
func (a planAssets) block(e models.FormatElement, story string) (*audio.Block, error) {
	switch e.Type {
	case models.ElementStory:
		return &audio.Block{Path: story}, nil
	case models.ElementGap:
		return &audio.Block{Gap: *e.Duration}, nil
	}
	asset, err := a.resolve(e.ID, e.Scope, e.Slot, e.AssetKind(), e.IsRequired())
	if asset == nil || err != nil {
		return nil, err
	}
	return &audio.Block{Path: asset.File}, nil
}

// resolve returns the asset, or nil after logging a missing optional one.
func (a planAssets) resolve(id string, scope models.AssetScope, slot string, kind models.AssetKind, required bool) (*models.Asset, error) {
	asset, err := a.find(scope, slot)
	switch {
	case err != nil:
		return nil, err
	case asset == nil && required:
		return nil, apperrors.MissingAsset(fmt.Sprintf("Required %s asset %s is missing", kind, a.owners.name(scope, slot)))
	case asset == nil:
		logger.Info("Skipping missing optional bulletin asset", "element", id, "scope", scope, "owner_id", a.owners.id(scope), "slot", slot)
		return nil, nil
	case asset.Kind != kind:
		return nil, apperrors.MissingAsset(fmt.Sprintf("Asset %s is %s, but the format needs %s",
			a.owners.name(scope, slot), asset.Kind, kind))
	}
	return asset, nil
}

// bed resolves bed under the plan blocks first through last; nil is a dry
// mix. The lead-in and fade come from the format, or else from the asset's
// cues.
func (a planAssets) bed(bed *models.FormatBed, first, last int) (*audio.Bed, error) {
	asset, err := a.resolve("bed", bed.Scope, bed.Slot, models.AssetSound, bed.IsRequired())
	if err != nil || asset == nil {
		return nil, err
	}
	planBed := &audio.Bed{Path: asset.File, First: first, Last: last, Gain: bed.Gain, Loop: bed.Loop, End: bed.End,
		LoopStart: asset.LoopStart, LoopEnd: asset.LoopEnd}
	leadIn := cmp.Or(bed.LeadIn.Seconds, asset.MixPoint)
	if leadIn == nil {
		return nil, apperrors.MissingAsset(fmt.Sprintf("Bed asset %s has no mix point for the lead-in",
			a.owners.name(bed.Scope, bed.Slot)))
	}
	planBed.LeadIn = *leadIn
	if fade := cmp.Or(bed.FadeSeconds, asset.FadeSeconds); fade != nil {
		planBed.FadeSeconds = *fade
	}
	if bed.End == models.BedEndBacktime && (asset.LoopEnd == nil || *asset.LoopEnd >= asset.DurationSeconds) {
		return nil, apperrors.InvalidTiming(fmt.Sprintf("Bed asset %s has no recorded ending after its loop to backtime",
			a.owners.name(bed.Scope, bed.Slot)))
	}
	return planBed, nil
}
