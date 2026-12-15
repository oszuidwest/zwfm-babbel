package services

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
)

// validFormat is the example format of the contract: opener, intro, two
// stories with a sting, a gap and an outro under one bed.
const validFormat = `{
  "version": 1,
  "elements": [
    {"id": "opener", "type": "sound", "scope": "station", "slot": "opener", "required": true},
    {"id": "intro", "type": "voice", "scope": "station_voice", "slot": "intro", "required": false, "offset": -2.5},
    {"id": "s1", "type": "story"},
    {"id": "sting", "type": "sound", "scope": "station", "slot": "sting", "required": false},
    {"id": "s2", "type": "story"},
    {"id": "silence", "type": "gap", "duration": 0.5},
    {"id": "outro", "type": "voice", "scope": "station_voice", "slot": "outro", "required": false}
  ],
  "bed": {"scope": "station_voice", "slot": "jingle", "required": false, "first": "intro", "last": "outro",
    "lead_in": {"cue": "mix_point"}, "gain": 0, "loop": true, "end": "fade", "fade_seconds": null}
}`

func TestValidateFormat(t *testing.T) {
	tests := []struct {
		name   string
		edit   func(f *models.Format)
		prefix string
		want   []string // field:code
	}{
		{name: "valid"},
		{name: "dry with only stories", edit: func(f *models.Format) {
			f.Elements, f.Bed = []models.FormatElement{{ID: "s1", Type: models.ElementStory}}, nil
		}},
		{name: "version", edit: func(f *models.Format) { f.Version = 2 }, want: []string{"version:invalid_choice"}},
		{name: "no story block", edit: func(f *models.Format) {
			f.Elements, f.Bed = []models.FormatElement{{ID: "g", Type: models.ElementGap, Duration: new(1.0)}}, nil
		}, want: []string{"elements:required"}},
		{name: "too many elements", edit: func(f *models.Format) {
			for range models.MaxFormatElements {
				f.Elements = append(f.Elements, models.FormatElement{ID: "g", Type: models.ElementGap, Duration: new(1.0)})
			}
		}, want: []string{"elements:too_long"}},
		{name: "too many story blocks", edit: func(f *models.Format) {
			for i := range models.MaxFormatStoryBlocks {
				f.Elements = append(f.Elements, models.FormatElement{ID: fmt.Sprintf("x%d", i), Type: models.ElementStory})
			}
		}, want: []string{"elements:too_long"}},
		{name: "id pattern and duplicate", edit: func(f *models.Format) {
			f.Elements[2].ID, f.Elements[4].ID = "S1", "opener"
		}, want: []string{"elements[2].id:invalid_format", "elements[4].id:duplicate"}},
		{name: "type", edit: func(f *models.Format) { f.Elements[5].Type = "weather" },
			want: []string{"elements[5].type:invalid_choice", "elements[5].duration:unsupported"}},
		{name: "reference scope and slot", edit: func(f *models.Format) {
			f.Elements[0].Scope, f.Elements[0].Slot = "voice", "Opener"
		}, want: []string{"elements[0].scope:invalid_choice", "elements[0].slot:invalid_format"}},
		{name: "story with a slot", edit: func(f *models.Format) { f.Elements[2].Slot = "x" },
			want: []string{"elements[2].slot:unsupported"}},
		{name: "gap duration", edit: func(f *models.Format) { f.Elements[5].Duration = new(0.0) },
			want: []string{"elements[5].duration:out_of_range"}},
		{name: "times past the cap", edit: func(f *models.Format) {
			f.Elements[1].Offset, f.Elements[5].Duration = new(-3600.5), new(3600.5)
			f.Bed.LeadIn, f.Bed.FadeSeconds = models.LeadIn{Seconds: new(3600.5)}, new(3600.5)
		}, want: []string{"elements[1].offset:out_of_range", "elements[5].duration:out_of_range",
			"bed.lead_in.seconds:out_of_range", "bed.fade_seconds:out_of_range"}},
		{name: "unknown anchors", edit: func(f *models.Format) { f.Bed.First, f.Bed.Last = "nope", "" },
			want: []string{"bed.first:not_found", "bed.last:not_found"}},
		{name: "anchor order", edit: func(f *models.Format) { f.Bed.First, f.Bed.Last = "outro", "intro" },
			want: []string{"bed.last:out_of_range"}},
		{name: "lead-in both", edit: func(f *models.Format) { f.Bed.LeadIn.Seconds = new(1.0) },
			want: []string{"bed.lead_in:required"}},
		{name: "lead-in neither", edit: func(f *models.Format) { f.Bed.LeadIn.Cue = "" },
			want: []string{"bed.lead_in:required"}},
		{name: "lead-in values", edit: func(f *models.Format) { f.Bed.LeadIn = models.LeadIn{Seconds: new(-1.0)} },
			want: []string{"bed.lead_in.seconds:out_of_range"}},
		{name: "lead-in cue", edit: func(f *models.Format) { f.Bed.LeadIn.Cue = "loop_start" },
			want: []string{"bed.lead_in.cue:invalid_choice"}},
		{name: "gain end fade", edit: func(f *models.Format) {
			f.Bed.Gain, f.Bed.End, f.Bed.FadeSeconds = 12.5, "stop", new(-0.1)
		}, want: []string{"bed.gain:out_of_range", "bed.end:invalid_choice", "bed.fade_seconds:out_of_range"}},
		{name: "prefix on station create", prefix: "format.", edit: func(f *models.Format) { f.Bed.Gain = -61 },
			want: []string{"format.bed.gain:out_of_range"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var f models.Format
			if err := json.Unmarshal([]byte(validFormat), &f); err != nil {
				t.Fatal(err)
			}
			if tt.edit != nil {
				tt.edit(&f)
			}
			var got []string
			for _, issue := range validateFormat(&f, tt.prefix) {
				got = append(got, issue.Field+":"+issue.Code)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("issues = %v, want %v", got, tt.want)
			}
		})
	}
}
