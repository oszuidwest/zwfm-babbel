package models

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
// the preceding block's end, 0 when nil: a pause is a gap block.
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
