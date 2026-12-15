package services

import (
	"fmt"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// AssetRef names an asset slot in a scope. The station_voice scope resolves
// on the bulletin's station-voice.
type AssetRef struct {
	Scope models.AssetScope
	Slot  string
}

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
	owner := "station"
	if scope == models.AssetScopeStationVoice {
		owner = "station-voice"
	}
	return fmt.Sprintf("%q of %s %d", slot, owner, o.id(scope))
}

// buildPlan fills the format's story blocks from left to right with the
// pinned story files in playback order and resolves its asset references in
// assets of owners, whose files are pinned too. A missing optional asset
// drops its block, or the bed, before offsets are applied; a missing required
// one or an asset of the wrong kind fails with bulletin.missing_asset.
func buildPlan(
	format *models.Format, stories []string, assets map[AssetRef]models.Asset, owners assetOwners, pauseSeconds float64,
) (audio.Plan, error) {
	if n := format.StoryBlocks(); n != len(stories) {
		return audio.Plan{}, fmt.Errorf("%d stories for %d story blocks", len(stories), n)
	}
	resolver := planAssets{assets, owners}
	var plan audio.Plan
	var previous models.ElementType
	position := make(map[string]int, len(format.Elements)) // element ID to plan index
	for _, e := range format.Elements {
		var block audio.Block
		switch e.Type {
		case models.ElementStory:
			block = audio.Block{Path: stories[0], Speech: true}
			stories = stories[1:]
		case models.ElementGap:
			block.Gap = *e.Duration
		default:
			asset, err := resolver.resolve(e.ID, e.Scope, e.Slot, e.AssetKind(), e.IsRequired())
			if err != nil {
				return audio.Plan{}, err
			}
			if asset == nil {
				continue
			}
			block = audio.Block{Path: asset.File, Speech: e.Type == models.ElementVoice}
		}
		if e.Offset != nil {
			block.Offset = *e.Offset
		} else if len(plan.Blocks) > 0 && spoken(previous) && spoken(e.Type) {
			block.Offset = pauseSeconds
		}
		position[e.ID] = len(plan.Blocks)
		plan.Blocks = append(plan.Blocks, block)
		previous = e.Type
	}

	bed, err := resolver.bed(format, position)
	if err != nil {
		return audio.Plan{}, err
	}
	plan.Bed = bed
	return plan, nil
}

// planAssets resolves format references to the bulletin's assets.
type planAssets struct {
	assets map[AssetRef]models.Asset
	owners assetOwners
}

// resolve returns the asset, or nil after logging a missing optional one.
func (a planAssets) resolve(id string, scope models.AssetScope, slot string, kind models.AssetKind, required bool) (*models.Asset, error) {
	asset, ok := a.assets[AssetRef{scope, slot}]
	switch {
	case !ok && required:
		return nil, apperrors.MissingAsset(fmt.Sprintf("Required %s asset %s is missing", kind, a.owners.name(scope, slot)))
	case !ok:
		logger.Info("Skipping missing optional bulletin asset", "element", id, "scope", scope, "slot", slot)
		return nil, nil
	case asset.Kind != kind:
		return nil, apperrors.MissingAsset(fmt.Sprintf("Asset %s is %s, but the format needs %s",
			a.owners.name(scope, slot), asset.Kind, kind))
	}
	return &asset, nil
}

// bed resolves the format's bed under its surviving anchors; nil is a dry
// mix. The lead-in and fade come from the format, or else from the asset's
// cues.
func (a planAssets) bed(format *models.Format, position map[string]int) (*audio.Bed, error) {
	bed := format.Bed
	if bed == nil {
		return nil, nil
	}
	// An empty anchor range is dry, whatever the bed's asset.
	first, last, ok := surviving(format, position, bed.First, bed.Last)
	if !ok {
		return nil, nil
	}
	asset, err := a.resolve("bed", bed.Scope, bed.Slot, models.AssetSound, bed.IsRequired())
	if err != nil || asset == nil {
		return nil, err
	}
	planBed := &audio.Bed{Path: asset.File, First: first, Last: last, Gain: bed.Gain, Loop: bed.Loop, End: bed.End,
		LoopStart: asset.LoopStart, LoopEnd: asset.LoopEnd}
	switch {
	case bed.LeadIn.Seconds != nil:
		planBed.LeadIn = *bed.LeadIn.Seconds
	case asset.MixPoint != nil:
		planBed.LeadIn = *asset.MixPoint
	default:
		return nil, apperrors.MissingAsset(fmt.Sprintf("Bed asset %s has no mix point for the lead-in",
			a.owners.name(bed.Scope, bed.Slot)))
	}
	if bed.End == models.BedEndBacktime && asset.LoopEnd == nil {
		return nil, apperrors.InvalidBacktime(fmt.Sprintf("Bed asset %s cannot backtime: it has no loop end",
			a.owners.name(bed.Scope, bed.Slot)))
	}
	switch {
	case bed.FadeSeconds != nil:
		planBed.FadeSeconds = *bed.FadeSeconds
	case asset.FadeSeconds != nil:
		planBed.FadeSeconds = *asset.FadeSeconds
	}
	return planBed, nil
}

// spoken reports whether a block is speech, which the station pause separates.
func spoken(t models.ElementType) bool {
	return t == models.ElementStory || t == models.ElementVoice
}

// surviving returns the plan indices of the first and last surviving blocks
// in the format's inclusive range from first to last.
func surviving(format *models.Format, position map[string]int, first, last string) (int, int, bool) {
	from, to := -1, -1
	inRange := false
	for _, e := range format.Elements {
		inRange = inRange || e.ID == first
		if !inRange {
			continue
		}
		if p, ok := position[e.ID]; ok {
			if from < 0 {
				from = p
			}
			to = p
		}
		if e.ID == last {
			break
		}
	}
	return from, to, from >= 0
}
