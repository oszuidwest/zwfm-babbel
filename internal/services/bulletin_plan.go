package services

import (
	"fmt"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// PlanAsset is a resolved asset: its file, audio kind and cues in seconds.
type PlanAsset struct {
	File        string
	Kind        string
	MixPoint    *float64
	LoopStart   *float64
	LoopEnd     *float64
	FadeSeconds *float64
}

// PlanStory is a selected story and its recording.
type PlanStory struct {
	ID   int64
	File string
}

// AssetRef names an asset slot in a scope. The caller resolves the
// station_voice scope on the bulletin's station-voice.
type AssetRef struct {
	Scope string
	Slot  string
}

// PlanElement is one block of a bulletin plan. Offset is the time from the
// preceding block's end, with the default rule applied.
type PlanElement struct {
	ID       string
	Type     models.ElementType
	Offset   float64
	Story    PlanStory  // story
	Asset    *PlanAsset // voice and sound
	Duration float64    // gap
}

// PlanBed is the bed under the elements First through Last (indices into
// BulletinPlan.Elements). LeadIn is in seconds, from the format or the
// asset's mix point; FadeSeconds is the format's or else the asset's.
type PlanBed struct {
	Asset       PlanAsset
	First, Last int
	LeadIn      float64
	Gain        float64
	Loop        bool
	End         string
	FadeSeconds float64
}

// BulletinPlan is a bulletin's blocks in playback order and its bed; a nil
// Bed is a dry mix.
type BulletinPlan struct {
	Elements []PlanElement
	Bed      *PlanBed
}

// buildPlan fills the format's story blocks from left to right with stories
// in playback order and resolves its asset references in assets. A missing
// optional asset drops its block, or the bed, before offsets are applied; a
// missing required one or an asset of the wrong kind fails.
func buildPlan(
	format *models.Format, stories []PlanStory, assets map[AssetRef]PlanAsset, pauseSeconds float64,
) (*BulletinPlan, error) {
	if n := format.StoryBlocks(); n != len(stories) {
		return nil, fmt.Errorf("%d stories for %d story blocks", len(stories), n)
	}
	resolver := planAssets(assets)
	plan := &BulletinPlan{}
	position := make(map[string]int, len(format.Elements)) // element ID to plan index
	for _, e := range format.Elements {
		el := PlanElement{ID: e.ID, Type: e.Type}
		switch e.Type {
		case models.ElementStory:
			el.Story, stories = stories[0], stories[1:]
		case models.ElementGap:
			el.Duration = *e.Duration
		default:
			asset, err := resolver.resolve(e.ID, e.Scope, e.Slot, e.AssetKind(), e.IsRequired())
			if err != nil {
				return nil, err
			}
			if asset == nil {
				continue
			}
			el.Asset = asset
		}
		if e.Offset != nil {
			el.Offset = *e.Offset
		} else if n := len(plan.Elements); n > 0 && spoken(plan.Elements[n-1].Type) && spoken(e.Type) {
			el.Offset = pauseSeconds
		}
		position[e.ID] = len(plan.Elements)
		plan.Elements = append(plan.Elements, el)
	}

	bed, err := resolver.bed(format, position)
	if err != nil {
		return nil, err
	}
	plan.Bed = bed
	return plan, nil
}

// planAssets resolves format references to the bulletin's assets.
type planAssets map[AssetRef]PlanAsset

// resolve returns the asset, or nil after logging a missing optional one.
func (a planAssets) resolve(id, scope, slot, kind string, required bool) (*PlanAsset, error) {
	asset, ok := a[AssetRef{scope, slot}]
	switch {
	case !ok && required:
		return nil, fmt.Errorf("%s: required %s asset %q is missing", id, scope, slot)
	case !ok:
		logger.Info("Skipping missing optional bulletin asset", "element", id, "scope", scope, "slot", slot)
		return nil, nil
	case asset.Kind != kind:
		return nil, fmt.Errorf("%s: %s asset %q is %s, want %s", id, scope, slot, asset.Kind, kind)
	}
	return &asset, nil
}

// bed resolves the format's bed under its surviving anchors; nil is a dry
// mix. The lead-in and fade come from the format, or else from the asset's
// cues.
func (a planAssets) bed(format *models.Format, position map[string]int) (*PlanBed, error) {
	bed := format.Bed
	if bed == nil {
		return nil, nil
	}
	// An empty anchor range is dry, whatever the bed's asset.
	first, last, ok := surviving(format, position, bed.First, bed.Last)
	if !ok {
		return nil, nil
	}
	asset, err := a.resolve("bed", bed.Scope, bed.Slot, "sound", bed.IsRequired())
	if err != nil || asset == nil {
		return nil, err
	}
	planBed := &PlanBed{Asset: *asset, First: first, Last: last, Gain: bed.Gain, Loop: bed.Loop, End: bed.End}
	switch {
	case bed.LeadIn.Seconds != nil:
		planBed.LeadIn = *bed.LeadIn.Seconds
	case asset.MixPoint != nil:
		planBed.LeadIn = *asset.MixPoint
	default:
		return nil, fmt.Errorf("bed: lead-in uses the mix point of %s asset %q, which has none", bed.Scope, bed.Slot)
	}
	if bed.End == models.BedEndBacktime && asset.LoopEnd == nil {
		return nil, fmt.Errorf("bed: backtime needs a recorded ending, but %s asset %q has no loop end", bed.Scope, bed.Slot)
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
