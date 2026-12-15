package services

import (
	"fmt"
	"math"
	"regexp"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
)

var elementIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// validateFormat checks everything in f that does not depend on stored audio.
// Field paths start with prefix, the format's path in the request ("" or
// "format.").
func validateFormat(f *models.Format, prefix string) []apperrors.FieldError {
	v := &formatIssues{prefix: prefix}
	if f.Version != models.FormatVersion {
		v.add("version", apperrors.CodeInvalidChoice, "must be %d", models.FormatVersion)
	}
	if len(f.Elements) > models.MaxFormatElements {
		v.add("elements", apperrors.CodeTooLong, "at most %d elements", models.MaxFormatElements)
		return v.issues
	}
	switch stories := f.StoryBlocks(); {
	case stories == 0:
		v.add("elements", apperrors.CodeRequired, "needs at least one story block")
	case stories > models.MaxFormatStoryBlocks:
		v.add("elements", apperrors.CodeTooLong, "at most %d story blocks", models.MaxFormatStoryBlocks)
	}

	index := make(map[string]int, len(f.Elements))
	for i, e := range f.Elements {
		v.element(fmt.Sprintf("elements[%d].", i), e)
		if _, taken := index[e.ID]; !taken {
			index[e.ID] = i
		} else if elementIDPattern.MatchString(e.ID) {
			v.add(fmt.Sprintf("elements[%d].id", i), apperrors.CodeDuplicate, "id %q is used twice", e.ID)
		}
	}
	if f.Bed != nil {
		v.bed(f.Bed, index)
	}
	return v.issues
}

type formatIssues struct {
	prefix string
	issues []apperrors.FieldError
}

func (v *formatIssues) add(field, code, format string, args ...any) {
	v.issues = append(v.issues, apperrors.FieldError{Field: v.prefix + field, Code: code, Message: fmt.Sprintf(format, args...)})
}

func (v *formatIssues) element(path string, e models.FormatElement) {
	if !elementIDPattern.MatchString(e.ID) {
		v.add(path+"id", apperrors.CodeInvalidFormat, "must match %s", elementIDPattern)
	}
	reference := e.Type == models.ElementVoice || e.Type == models.ElementSound
	switch e.Type {
	case models.ElementVoice, models.ElementSound:
		v.reference(path, e.Scope, e.Slot)
	case models.ElementGap:
		if e.Duration == nil || *e.Duration <= 0 || *e.Duration > models.MaxFormatSeconds {
			v.add(path+"duration", apperrors.CodeOutOfRange, "a gap needs a duration above 0 and up to %d seconds", models.MaxFormatSeconds)
		}
	case models.ElementStory:
	default:
		v.add(path+"type", apperrors.CodeInvalidChoice, "must be story, voice, sound or gap")
	}
	if !reference {
		v.unsupported(path+"scope", e.Scope != "")
		v.unsupported(path+"slot", e.Slot != "")
		v.unsupported(path+apperrors.CodeRequired, e.Required != nil)
	}
	if e.Type != models.ElementGap && e.Duration != nil {
		v.add(path+"duration", apperrors.CodeUnsupported, "only a gap takes a duration")
	}
	if e.Offset != nil && math.Abs(*e.Offset) > models.MaxFormatSeconds {
		v.add(path+"offset", apperrors.CodeOutOfRange, "must be between -%d and %d seconds", models.MaxFormatSeconds, models.MaxFormatSeconds)
	}
}

func (v *formatIssues) unsupported(field string, set bool) {
	if set {
		v.add(field, apperrors.CodeUnsupported, "only voice and sound blocks take this field")
	}
}

func (v *formatIssues) bed(b *models.FormatBed, index map[string]int) {
	v.reference("bed.", b.Scope, b.Slot)
	first, okFirst := index[b.First]
	last, okLast := index[b.Last]
	if !okFirst {
		v.add("bed.first", apperrors.CodeNotFound, "no element has id %q", b.First)
	}
	if !okLast {
		v.add("bed.last", apperrors.CodeNotFound, "no element has id %q", b.Last)
	}
	if okFirst && okLast && first > last {
		v.add("bed.last", apperrors.CodeOutOfRange, "must not come before bed.first")
	}
	v.leadIn(b.LeadIn)
	if b.Gain < -60 || b.Gain > 12 {
		v.add("bed.gain", apperrors.CodeOutOfRange, "must be between -60 and 12 dB")
	}
	if b.End != models.BedEndCut && b.End != models.BedEndFade && b.End != models.BedEndBacktime {
		v.add("bed.end", apperrors.CodeInvalidChoice, "must be cut, fade or backtime")
	}
	if b.FadeSeconds != nil && (*b.FadeSeconds < 0 || *b.FadeSeconds > models.MaxFormatSeconds) {
		v.add("bed.fade_seconds", apperrors.CodeOutOfRange, "must be between 0 and %d seconds", models.MaxFormatSeconds)
	}
}

func (v *formatIssues) leadIn(l models.LeadIn) {
	switch {
	case (l.Seconds == nil) == (l.Cue == ""):
		v.add("bed.lead_in", apperrors.CodeRequired, "give either seconds or cue")
	case l.Seconds != nil && (*l.Seconds < 0 || *l.Seconds > models.MaxFormatSeconds):
		v.add("bed.lead_in.seconds", apperrors.CodeOutOfRange, "must be between 0 and %d seconds", models.MaxFormatSeconds)
	case l.Seconds == nil && l.Cue != "mix_point":
		v.add("bed.lead_in.cue", apperrors.CodeInvalidChoice, "must be mix_point")
	}
}

func (v *formatIssues) reference(path string, scope models.AssetScope, slot string) {
	if scope != models.AssetScopeStation && scope != models.AssetScopeStationVoice {
		v.add(path+"scope", apperrors.CodeInvalidChoice, "must be station or station_voice")
	}
	if !models.AssetSlotPattern.MatchString(slot) {
		v.add(path+"slot", apperrors.CodeInvalidFormat, "must match %s", models.AssetSlotPattern)
	}
}
