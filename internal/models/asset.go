package models

import (
	"fmt"
	"math"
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

// AssetOwner describes the owner of a scope's assets. The fixed table and
// column names keep SQL identifiers out of requests.
type AssetOwner struct {
	Route      string // API route of the owners
	Permission string // permission resource of the owners and their assets
	Name       string // owner in messages
	Resource   string // owner in errors
	Table      string // asset table
	Column     string // owner column of Table
	OwnerTable string
}

var assetOwners = map[AssetScope]AssetOwner{
	AssetScopeStation: {Route: "/stations", Permission: "stations", Name: "station", Resource: "Station",
		Table: "station_assets", Column: "station_id", OwnerTable: "stations"},
	AssetScopeStationVoice: {Route: "/station-voices", Permission: "voices", Name: "station-voice", Resource: "StationVoice",
		Table: "station_voice_assets", Column: "station_voice_id", OwnerTable: "station_voices"},
}

// Owner describes the owner of the scope's assets.
func (s AssetScope) Owner() AssetOwner { return assetOwners[s] }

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
	return fmt.Sprintf("%s/%d/assets/%s/audio", scope.Owner().Route, ownerID, slot)
}

// RoundMillis rounds seconds to whole milliseconds, as the DECIMAL columns of
// assets do.
func RoundMillis(seconds float64) float64 {
	return math.Round(seconds*1000) / 1000
}

// CueFits reports whether a cue at seconds lies between 0 and limit, the
// length of its recording; it is false for NaN.
func CueFits(seconds, limit float64) bool {
	return seconds >= 0 && seconds <= limit
}
