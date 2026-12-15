package services

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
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
	jingle := models.Asset{File: "jingle.wav", Kind: models.AssetSound, MixPoint: new(4.0), LoopStart: new(3.0), LoopEnd: new(20.0), FadeSeconds: new(1.5)}
	// Assets by scope/slot.
	full := map[string]models.Asset{
		"station/opener": sound("opener.wav"), "station/sting": sound("sting.wav"),
		"station_voice/intro": speech("intro.wav"), "station_voice/outro": speech("outro.wav"),
		"station_voice/jingle": jingle,
	}
	without := func(refs ...string) map[string]models.Asset {
		m := maps.Clone(full)
		for _, ref := range refs {
			delete(m, ref)
		}
		return m
	}

	fadingBed := func(last int) *audio.Bed {
		return &audio.Bed{Path: "jingle.wav", First: 1, Last: last, LeadIn: 4, Gain: -3, Loop: true,
			LoopStart: new(3.0), LoopEnd: new(20.0), End: "fade", FadeSeconds: 1.5}
	}
	cutBed := fadingBed(6)
	cutBed.LeadIn, cutBed.End, cutBed.FadeSeconds = 2, "cut", 0

	tests := []struct {
		name    string
		edit    func(f *models.Format)
		assets  map[string]models.Asset
		want    string // blocks in playback order
		wantBed *audio.Bed
		wantErr string
	}{
		{name: "full", assets: full,
			want: "opener.wav@0 intro.wav@-2.5 11.wav@1 sting.wav@0 22.wav@0 gap0.5@0 outro.wav@0", wantBed: fadingBed(6)},
		// Skipping the optional sting restores the spoken pause between the stories.
		{name: "optional sting skipped", assets: without("station/sting"),
			want: "opener.wav@0 intro.wav@-2.5 11.wav@1 22.wav@1 gap0.5@0 outro.wav@0", wantBed: fadingBed(5)},
		// The bed runs from the first surviving anchor in its range.
		{name: "optional intro and outro skipped", assets: without("station_voice/intro", "station_voice/outro"),
			want: "opener.wav@0 11.wav@0 sting.wav@0 22.wav@0 gap0.5@0", wantBed: fadingBed(4)},
		{name: "optional bed skipped", assets: without("station_voice/jingle"),
			want: "opener.wav@0 intro.wav@-2.5 11.wav@1 sting.wav@0 22.wav@0 gap0.5@0 outro.wav@0"},
		{name: "explicit zero and seconds lead-in", assets: full, edit: func(f *models.Format) {
			f.Elements[2].Offset = new(0.0)
			f.Bed.LeadIn, f.Bed.FadeSeconds, f.Bed.End = models.LeadIn{Seconds: new(2.0)}, new(0.0), "cut"
		}, want: "opener.wav@0 intro.wav@-2.5 11.wav@0 sting.wav@0 22.wav@0 gap0.5@0 outro.wav@0", wantBed: cutBed},
		// Even a required bed that is missing: an empty range is dry.
		{name: "empty bed range is dry", assets: without("station_voice/intro", "station_voice/jingle"), edit: func(f *models.Format) {
			f.Bed.First, f.Bed.Last, f.Bed.Required = "intro", "intro", nil
		}, want: "opener.wav@0 11.wav@0 sting.wav@0 22.wav@0 gap0.5@0 outro.wav@0"},
		{name: "required opener missing", assets: without("station/opener"), wantErr: `bulletin.missing_asset Required sound asset "opener" of station 3 is missing`},
		{name: "required bed missing", assets: without("station_voice/jingle"), edit: func(f *models.Format) { f.Bed.Required = nil },
			wantErr: `bulletin.missing_asset Required sound asset "jingle" of station-voice 7 is missing`},
		{name: "wrong kind", assets: full, edit: func(f *models.Format) { f.Elements[0].Slot = "intro"; f.Elements[0].Scope = "station_voice" },
			wantErr: `bulletin.missing_asset Asset "intro" of station-voice 7 is speech, but the format needs sound`},
		{name: "mix point cue without a mix point", assets: map[string]models.Asset{"station/opener": sound("o.wav"), "station_voice/jingle": sound("j.wav")},
			wantErr: `bulletin.missing_asset Bed asset "jingle" of station-voice 7 has no mix point for the lead-in`},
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
			resolve := func(scope models.AssetScope, slot string) (*models.Asset, error) {
				if asset, ok := tt.assets[string(scope)+"/"+slot]; ok {
					return &asset, nil
				}
				return nil, nil
			}
			plan, err := buildPlan(&format, []string{"11.wav", "22.wav"}, resolve, assetOwners{3, 7}, 1)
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
			if got := describeBlocks(plan.Blocks); got != tt.want {
				t.Errorf("blocks = %s\nwant   %s", got, tt.want)
			}
			if !reflect.DeepEqual(plan.Bed, tt.wantBed) {
				t.Errorf("bed = %+v, want %+v", plan.Bed, tt.wantBed)
			}
		})
	}
}

// describeBlocks lists the blocks as file@offset or gap seconds@offset.
func describeBlocks(blocks []audio.Block) string {
	var parts []string
	for _, b := range blocks {
		name := b.Path
		if b.Path == "" {
			name = fmt.Sprintf("gap%g", b.Gap)
		}
		parts = append(parts, fmt.Sprintf("%s@%g", name, b.Offset))
	}
	return strings.Join(parts, " ")
}
