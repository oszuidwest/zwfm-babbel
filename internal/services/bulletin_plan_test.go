package services

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
)

// planFormat is the contract's example format: opener, intro 2.5 s before
// the opener ends, story, optional sting, story, gap, outro, one bed.
const planFormat = `{"version": 1, "elements": [
  {"id": "opener", "type": "sound", "scope": "station", "slot": "opener"},
  {"id": "intro", "type": "voice", "scope": "station_voice", "slot": "intro", "required": false, "offset": -2.5},
  {"id": "s1", "type": "story"},
  {"id": "sting", "type": "sound", "scope": "station", "slot": "sting", "required": false},
  {"id": "s2", "type": "story"},
  {"id": "silence", "type": "gap", "duration": 0.5},
  {"id": "outro", "type": "voice", "scope": "station_voice", "slot": "outro", "required": false}],
 "bed": {"scope": "station_voice", "slot": "jingle", "required": false, "first": "intro", "last": "outro",
  "lead_in": {"cue": "mix_point"}, "gain": -3, "loop": true, "end": "fade", "fade_seconds": null}}`

func TestBuildPlan(t *testing.T) {
	sound := func(file string) models.Asset { return models.Asset{File: file, Kind: models.AssetSound} }
	speech := func(file string) models.Asset { return models.Asset{File: file, Kind: models.AssetSpeech} }
	jingle := models.Asset{File: "jingle.wav", Kind: models.AssetSound, MixPoint: new(4.0), LoopEnd: new(20.0), FadeSeconds: new(1.5)}
	full := map[AssetRef]models.Asset{
		{"station", "opener"}: sound("opener.wav"), {"station", "sting"}: sound("sting.wav"),
		{"station_voice", "intro"}: speech("intro.wav"), {"station_voice", "outro"}: speech("outro.wav"),
		{"station_voice", "jingle"}: jingle,
	}
	without := func(slots ...string) map[AssetRef]models.Asset {
		m := map[AssetRef]models.Asset{}
		for ref, a := range full {
			m[ref] = a
		}
		for _, slot := range slots {
			for ref := range m {
				if ref.Slot == slot {
					delete(m, ref)
				}
			}
		}
		return m
	}

	tests := []struct {
		name    string
		edit    func(f *models.Format)
		assets  map[AssetRef]models.Asset
		want    string // id@offset per element, then the bed
		wantErr string
	}{
		{name: "full", assets: full,
			want: "opener.wav@0 intro.wav*@-2.5 11.wav*@1 sting.wav@0 22.wav*@0 gap0.5@0 outro.wav*@0 jingle.wav[1..6 lead=4 fade=1.5]"},
		// Skipping the optional sting restores the spoken pause between the stories.
		{name: "optional sting skipped", assets: without("sting"),
			want: "opener.wav@0 intro.wav*@-2.5 11.wav*@1 22.wav*@1 gap0.5@0 outro.wav*@0 jingle.wav[1..5 lead=4 fade=1.5]"},
		// The bed runs from the first surviving anchor in its range.
		{name: "optional intro and outro skipped", assets: without("intro", "outro"),
			want: "opener.wav@0 11.wav*@0 sting.wav@0 22.wav*@0 gap0.5@0 jingle.wav[1..4 lead=4 fade=1.5]"},
		{name: "optional bed skipped", assets: without("jingle"),
			want: "opener.wav@0 intro.wav*@-2.5 11.wav*@1 sting.wav@0 22.wav*@0 gap0.5@0 outro.wav*@0"},
		{name: "explicit zero and seconds lead-in", assets: full, edit: func(f *models.Format) {
			f.Elements[2].Offset = new(0.0)
			f.Bed.LeadIn, f.Bed.FadeSeconds, f.Bed.End = models.LeadIn{Seconds: new(2.0)}, new(0.0), "cut"
		}, want: "opener.wav@0 intro.wav*@-2.5 11.wav*@0 sting.wav@0 22.wav*@0 gap0.5@0 outro.wav*@0 jingle.wav[1..6 lead=2 fade=0]"},
		// Even a required bed that is missing: an empty range is dry.
		{name: "empty bed range is dry", assets: without("intro", "jingle"), edit: func(f *models.Format) {
			f.Bed.First, f.Bed.Last, f.Bed.Required = "intro", "intro", nil
		}, want: "opener.wav@0 11.wav*@0 sting.wav@0 22.wav*@0 gap0.5@0 outro.wav*@0"},
		{name: "required opener missing", assets: without("opener"), wantErr: `bulletin.missing_asset Required sound asset "opener" of station 3 is missing`},
		{name: "required bed missing", assets: without("jingle"), edit: func(f *models.Format) { f.Bed.Required = nil },
			wantErr: `bulletin.missing_asset Required sound asset "jingle" of station-voice 7 is missing`},
		{name: "wrong kind", assets: full, edit: func(f *models.Format) { f.Elements[0].Slot = "intro"; f.Elements[0].Scope = "station_voice" },
			wantErr: `bulletin.missing_asset Asset "intro" of station-voice 7 is speech, but the format needs sound`},
		{name: "mix point cue without a mix point", assets: map[AssetRef]models.Asset{{"station", "opener"}: sound("o.wav"), {"station_voice", "jingle"}: sound("j.wav")},
			wantErr: `bulletin.missing_asset Bed asset "jingle" of station-voice 7 has no mix point for the lead-in`},
		{name: "backtime without a recorded ending", edit: func(f *models.Format) { f.Bed.End = "backtime" },
			assets:  map[AssetRef]models.Asset{{"station", "opener"}: sound("o.wav"), {"station_voice", "jingle"}: {File: "j.wav", Kind: models.AssetSound, MixPoint: new(1.0)}},
			wantErr: `bulletin.invalid_backtime Bed asset "jingle" of station-voice 7 cannot backtime: it has no loop end`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var format models.Format
			if err := json.Unmarshal([]byte(planFormat), &format); err != nil {
				t.Fatal(err)
			}
			if tt.edit != nil {
				tt.edit(&format)
			}
			plan, err := buildPlan(&format, []string{"11.wav", "22.wav"}, tt.assets, assetOwners{3, 7}, 1)
			if tt.wantErr != "" {
				conflict, _ := errors.AsType[*apperrors.ConflictError](err)
				if conflict == nil || conflict.Code+" "+conflict.Message != tt.wantErr {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := describePlan(plan); got != tt.want {
				t.Errorf("plan = %s\nwant   %s", got, tt.want)
			}
		})
	}
}

// describePlan lists each block as file@offset, speech marked with a star
// and gaps as their length, then the bed's anchors, lead-in and fade.
func describePlan(plan audio.Plan) string {
	var parts []string
	for _, b := range plan.Blocks {
		name := b.Path
		if b.Path == "" {
			name = fmt.Sprintf("gap%g", b.Gap)
		}
		if b.Speech {
			name += "*"
		}
		parts = append(parts, fmt.Sprintf("%s@%g", name, b.Offset))
	}
	if b := plan.Bed; b != nil {
		parts = append(parts, fmt.Sprintf("%s[%d..%d lead=%g fade=%g]", b.Path, b.First, b.Last, b.LeadIn, b.FadeSeconds))
	}
	return strings.Join(parts, " ")
}

func TestBuildPlanNeedsOneStoryPerBlock(t *testing.T) {
	format := &models.Format{Version: 1, Elements: []models.FormatElement{{ID: "s1", Type: models.ElementStory}}}
	if _, err := buildPlan(format, []string{"1.wav", "2.wav"}, nil, assetOwners{}, 1); err == nil {
		t.Fatal("want an error for two stories in one story block")
	}
}
