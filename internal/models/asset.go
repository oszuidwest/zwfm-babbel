package models

import (
	"fmt"
	"regexp"
	"time"
)

// AssetScope names the owner of an asset: a station, or a station-voice.
type AssetScope string

const (
	// AssetScopeStation resolves an asset on the station.
	AssetScopeStation AssetScope = "station"
	// AssetScopeStationVoice resolves an asset on the station-voice.
	AssetScopeStationVoice AssetScope = "station_voice"
)

// AssetKind is how an asset's audio is processed and where it can play.
type AssetKind string

const (
	// AssetSpeech is processed like story audio: mono at -16 LUFS.
	AssetSpeech AssetKind = "speech"
	// AssetSound keeps its stereo level. Only a sound carries cues.
	AssetSound AssetKind = "sound"
)

// AssetSlotPattern matches a valid slot name.
var AssetSlotPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Asset is one named recording of a station or station-voice. Cues are in
// seconds into the file; nil means unset.
type Asset struct {
	ID              int64     `json:"-"`
	Slot            string    `json:"slot"`
	Kind            AssetKind `json:"kind"`
	File            string    `json:"-"`
	DurationSeconds float64   `json:"duration_seconds"`
	MixPoint        *float64  `json:"mix_point"`
	LoopStart       *float64  `json:"loop_start"`
	LoopEnd         *float64  `json:"loop_end"`
	// FadeSeconds is the default bed fade of this recording.
	FadeSeconds *float64  `json:"fade_seconds"`
	CreatedAt   time.Time `json:"-"`
	UpdatedAt   time.Time `json:"updated_at"`

	AudioURL string `gorm:"-" json:"audio_url"`
}

// AssetAudioURL returns the API URL of the audio of slot of an owner in scope.
func AssetAudioURL(scope AssetScope, ownerID int64, slot string) string {
	route := "/stations"
	if scope == AssetScopeStationVoice {
		route = "/station-voices"
	}
	return fmt.Sprintf("%s/%d/assets/%s/audio", route, ownerID, slot)
}
