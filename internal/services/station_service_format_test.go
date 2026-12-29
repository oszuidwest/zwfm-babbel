package services

import (
	"slices"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
)

// Required references must exist on the station and on every station-voice;
// a stored asset of the wrong kind fails even when the reference is optional.
func TestCheckFormatAssets(t *testing.T) {
	optional := false
	format := &models.Format{Version: 1, Elements: []models.FormatElement{
		{ID: "opener", Type: models.ElementSound, Scope: "station", Slot: "opener"},
		{ID: "intro", Type: models.ElementVoice, Scope: "station_voice", Slot: "intro"},
		{ID: "s1", Type: models.ElementStory},
		{ID: "sting", Type: models.ElementSound, Scope: "station", Slot: "sting", Required: &optional},
	}, Bed: &models.FormatBed{Scope: "station_voice", Slot: "jingle", Required: &optional}}

	tests := []struct {
		name    string
		station map[string]*models.Asset
		voices  []repository.StationVoiceSlots
		want    []string
	}{
		{name: "complete", station: map[string]*models.Asset{"opener": {Kind: "sound"}}, voices: []repository.StationVoiceSlots{
			{VoiceName: "Anna", Assets: map[string]*models.Asset{"intro": {Kind: "speech"}, "jingle": {Kind: "sound"}}},
			{VoiceName: "Bob", Assets: map[string]*models.Asset{"intro": {Kind: "speech"}}},
		}},
		{name: "no voices selectable", station: map[string]*models.Asset{"opener": {Kind: "sound"}}},
		{name: "missing per voice", station: map[string]*models.Asset{"opener": {Kind: "sound"}}, voices: []repository.StationVoiceSlots{
			{VoiceName: "Anna", Assets: map[string]*models.Asset{}}, {VoiceName: "Bob", Assets: map[string]*models.Asset{"intro": {Kind: "speech"}}},
		}, want: []string{`elements[1].slot:not_found:station-voice "Anna" has no "intro" asset`}},
		{name: "wrong kinds", station: map[string]*models.Asset{"opener": {Kind: "speech"}, "sting": {Kind: "speech"}}, voices: []repository.StationVoiceSlots{
			{VoiceName: "Anna", Assets: map[string]*models.Asset{"intro": {Kind: "speech"}, "jingle": {Kind: "speech"}}},
		}, want: []string{
			`elements[0].slot:invalid_choice:the station has speech audio in "opener", this reference plays sound`,
			`elements[3].slot:invalid_choice:the station has speech audio in "sting", this reference plays sound`,
			`bed.slot:invalid_choice:station-voice "Anna" has speech audio in "jingle", this reference plays sound`,
		}},
		{name: "no assets", want: []string{`elements[0].slot:not_found:the station has no "opener" asset`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, issue := range checkFormatAssets(format, tt.station, tt.voices) {
				got = append(got, issue.Field+":"+issue.Code+":"+issue.Message)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("issues = %q\nwant %q", got, tt.want)
			}
		})
	}
}
