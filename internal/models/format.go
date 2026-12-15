package models

import (
	"fmt"
	"math"
	"regexp"
)

// ElementType is the kind of block in a bulletin format.
type ElementType string

// Bulletin format block types.
const (
	ElementStory ElementType = "story"
	ElementVoice ElementType = "voice"
	ElementSound ElementType = "sound"
	ElementGap   ElementType = "gap"
)

// Format limits.
const (
	FormatVersion        = 1
	MaxFormatElements    = 50
	MaxFormatStoryBlocks = 20
	// MaxFormatSeconds bounds every time in a format, in seconds either way.
	MaxFormatSeconds = 3600
)

// Format is a station's bulletin format: its blocks in playback order and an
// optional bed. It is stored as one JSON document in stations.format.
type Format struct {
	Version  int             `json:"version"`
	Elements []FormatElement `json:"elements"`
	Bed      *FormatBed      `json:"bed,omitempty"`
}

// FormatElement is one block. Voice and sound blocks reference an asset slot
// in a scope; a gap is silence of Duration seconds. Offset is the time from
// the preceding block's end; nil applies the default rule.
type FormatElement struct {
	ID       string      `json:"id"`
	Type     ElementType `json:"type"`
	Scope    AssetScope  `json:"scope,omitempty"`
	Slot     string      `json:"slot,omitempty"`
	Required *bool       `json:"required,omitempty"`
	Duration *float64    `json:"duration,omitempty"`
	Offset   *float64    `json:"offset,omitempty"`
}

// FormatBed is a sound asset under the blocks from First through Last.
type FormatBed struct {
	Scope       AssetScope `json:"scope"`
	Slot        string     `json:"slot"`
	Required    *bool      `json:"required,omitempty"`
	First       string     `json:"first"`
	Last        string     `json:"last"`
	LeadIn      LeadIn     `json:"lead_in"`
	Gain        float64    `json:"gain"`
	Loop        bool       `json:"loop"`
	End         string     `json:"end"`
	FadeSeconds *float64   `json:"fade_seconds"`
}

// LeadIn is the time from the bed's start to its first anchor: fixed seconds
// or the asset's mix_point cue.
type LeadIn struct {
	Seconds *float64 `json:"seconds,omitempty"`
	Cue     string   `json:"cue,omitempty"`
}

// Bed endings.
const (
	BedEndCut      = "cut"
	BedEndFade     = "fade"
	BedEndBacktime = "backtime"
)

// IsRequired reports whether the element's asset must exist; true by default.
func (e FormatElement) IsRequired() bool { return e.Required == nil || *e.Required }

// IsRequired reports whether the bed's asset must exist; true by default.
func (b FormatBed) IsRequired() bool { return b.Required == nil || *b.Required }

// AssetKind is the audio kind a reference needs: speech for a voice block,
// sound for a sound block and the bed.
func (e FormatElement) AssetKind() AssetKind {
	if e.Type == ElementVoice {
		return AssetSpeech
	}
	return AssetSound
}

// StoryBlocks counts the format's story blocks.
func (f *Format) StoryBlocks() int {
	n := 0
	for _, e := range f.Elements {
		if e.Type == ElementStory {
			n++
		}
	}
	return n
}

// FieldIssue is one rejected format value. It converts to
// apperrors.FieldError, which models cannot import.
type FieldIssue struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

var elementIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Validate checks everything that does not depend on stored audio. Field
// paths start with prefix, the format's path in the request ("" or
// "format.").
func (f *Format) Validate(prefix string) []FieldIssue {
	v := &formatIssues{prefix: prefix}
	if f.Version != FormatVersion {
		v.add("version", "invalid_choice", "must be %d", FormatVersion)
	}
	if len(f.Elements) > MaxFormatElements {
		v.add("elements", "too_long", "at most %d elements", MaxFormatElements)
		return v.issues
	}
	switch stories := f.StoryBlocks(); {
	case stories == 0:
		v.add("elements", "required", "needs at least one story block")
	case stories > MaxFormatStoryBlocks:
		v.add("elements", "too_long", "at most %d story blocks", MaxFormatStoryBlocks)
	}

	index := make(map[string]int, len(f.Elements))
	for i, e := range f.Elements {
		v.element(fmt.Sprintf("elements[%d].", i), e)
		if _, taken := index[e.ID]; !taken {
			index[e.ID] = i
		} else if elementIDPattern.MatchString(e.ID) {
			v.add(fmt.Sprintf("elements[%d].id", i), "duplicate", "id %q is used twice", e.ID)
		}
	}
	if f.Bed != nil {
		v.bed(f.Bed, index)
	}
	return v.issues
}

type formatIssues struct {
	prefix string
	issues []FieldIssue
}

func (v *formatIssues) add(field, code, format string, args ...any) {
	v.issues = append(v.issues, FieldIssue{Field: v.prefix + field, Code: code, Message: fmt.Sprintf(format, args...)})
}

func (v *formatIssues) element(path string, e FormatElement) {
	if !elementIDPattern.MatchString(e.ID) {
		v.add(path+"id", "invalid_format", "must match %s", elementIDPattern)
	}
	reference := e.Type == ElementVoice || e.Type == ElementSound
	switch e.Type {
	case ElementVoice, ElementSound:
		v.reference(path, e.Scope, e.Slot)
	case ElementGap:
		if e.Duration == nil || *e.Duration <= 0 || *e.Duration > MaxFormatSeconds {
			v.add(path+"duration", "out_of_range", "a gap needs a duration above 0 and up to %d seconds", MaxFormatSeconds)
		}
	case ElementStory:
	default:
		v.add(path+"type", "invalid_choice", "must be story, voice, sound or gap")
	}
	if !reference {
		v.unsupported(path+"scope", e.Scope != "")
		v.unsupported(path+"slot", e.Slot != "")
		v.unsupported(path+"required", e.Required != nil)
	}
	if e.Type != ElementGap && e.Duration != nil {
		v.add(path+"duration", "unsupported", "only a gap takes a duration")
	}
	if e.Offset != nil && math.Abs(*e.Offset) > MaxFormatSeconds {
		v.add(path+"offset", "out_of_range", "must be between -%d and %d seconds", MaxFormatSeconds, MaxFormatSeconds)
	}
}

func (v *formatIssues) unsupported(field string, set bool) {
	if set {
		v.add(field, "unsupported", "only voice and sound blocks take this field")
	}
}

func (v *formatIssues) bed(b *FormatBed, index map[string]int) {
	v.reference("bed.", b.Scope, b.Slot)
	first, okFirst := index[b.First]
	last, okLast := index[b.Last]
	if !okFirst {
		v.add("bed.first", "not_found", "no element has id %q", b.First)
	}
	if !okLast {
		v.add("bed.last", "not_found", "no element has id %q", b.Last)
	}
	if okFirst && okLast && first > last {
		v.add("bed.last", "out_of_range", "must not come before bed.first")
	}
	v.leadIn(b.LeadIn)
	if b.Gain < -60 || b.Gain > 12 {
		v.add("bed.gain", "out_of_range", "must be between -60 and 12 dB")
	}
	if b.End != BedEndCut && b.End != BedEndFade && b.End != BedEndBacktime {
		v.add("bed.end", "invalid_choice", "must be cut, fade or backtime")
	}
	if b.FadeSeconds != nil && (*b.FadeSeconds < 0 || *b.FadeSeconds > MaxFormatSeconds) {
		v.add("bed.fade_seconds", "out_of_range", "must be between 0 and %d seconds", MaxFormatSeconds)
	}
}

func (v *formatIssues) leadIn(l LeadIn) {
	switch {
	case (l.Seconds == nil) == (l.Cue == ""):
		v.add("bed.lead_in", "required", "give either seconds or cue")
	case l.Seconds != nil && (*l.Seconds < 0 || *l.Seconds > MaxFormatSeconds):
		v.add("bed.lead_in.seconds", "out_of_range", "must be between 0 and %d seconds", MaxFormatSeconds)
	case l.Seconds == nil && l.Cue != "mix_point":
		v.add("bed.lead_in.cue", "invalid_choice", "must be mix_point")
	}
}

func (v *formatIssues) reference(path string, scope AssetScope, slot string) {
	if scope != AssetScopeStation && scope != AssetScopeStationVoice {
		v.add(path+"scope", "invalid_choice", "must be station or station_voice")
	}
	if !AssetSlotPattern.MatchString(slot) {
		v.add(path+"slot", "invalid_format", "must match %s", AssetSlotPattern)
	}
}
