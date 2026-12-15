package services

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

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
	sound := func(file string) PlanAsset { return PlanAsset{File: file, Kind: "sound"} }
	speech := func(file string) PlanAsset { return PlanAsset{File: file, Kind: "speech"} }
	jingle := PlanAsset{File: "jingle.wav", Kind: "sound", MixPoint: new(4.0), LoopEnd: new(20.0), FadeSeconds: new(1.5)}
	full := map[AssetRef]PlanAsset{
		{"station", "opener"}: sound("opener.wav"), {"station", "sting"}: sound("sting.wav"),
		{"station_voice", "intro"}: speech("intro.wav"), {"station_voice", "outro"}: speech("outro.wav"),
		{"station_voice", "jingle"}: jingle,
	}
	without := func(slots ...string) map[AssetRef]PlanAsset {
		m := map[AssetRef]PlanAsset{}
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
		assets  map[AssetRef]PlanAsset
		want    string // id@offset per element, then the bed
		wantErr string
	}{
		{name: "full", assets: full,
			want: "opener@0 intro@-2.5 s1:11@1 sting@0 s2:22@0 silence@0 outro@0 bed[1..6 lead=4 fade=1.5]"},
		// Skipping the optional sting restores the spoken pause between the stories.
		{name: "optional sting skipped", assets: without("sting"),
			want: "opener@0 intro@-2.5 s1:11@1 s2:22@1 silence@0 outro@0 bed[1..5 lead=4 fade=1.5]"},
		// The bed runs from the first surviving anchor in its range.
		{name: "optional intro and outro skipped", assets: without("intro", "outro"),
			want: "opener@0 s1:11@0 sting@0 s2:22@0 silence@0 bed[1..4 lead=4 fade=1.5]"},
		{name: "optional bed skipped", assets: without("jingle"),
			want: "opener@0 intro@-2.5 s1:11@1 sting@0 s2:22@0 silence@0 outro@0"},
		{name: "explicit zero and seconds lead-in", assets: full, edit: func(f *models.Format) {
			f.Elements[2].Offset = new(0.0)
			f.Bed.LeadIn, f.Bed.FadeSeconds, f.Bed.End = models.LeadIn{Seconds: new(2.0)}, new(0.0), "cut"
		}, want: "opener@0 intro@-2.5 s1:11@0 sting@0 s2:22@0 silence@0 outro@0 bed[1..6 lead=2 fade=0]"},
		// Even a required bed that is missing: an empty range is dry.
		{name: "empty bed range is dry", assets: without("intro", "jingle"), edit: func(f *models.Format) {
			f.Bed.First, f.Bed.Last, f.Bed.Required = "intro", "intro", nil
		}, want: "opener@0 s1:11@0 sting@0 s2:22@0 silence@0 outro@0"},
		{name: "required opener missing", assets: without("opener"), wantErr: `opener: required station asset "opener" is missing`},
		{name: "required bed missing", assets: without("jingle"), edit: func(f *models.Format) { f.Bed.Required = nil },
			wantErr: `bed: required station_voice asset "jingle" is missing`},
		{name: "wrong kind", assets: full, edit: func(f *models.Format) { f.Elements[0].Slot = "intro"; f.Elements[0].Scope = "station_voice" },
			wantErr: `opener: station_voice asset "intro" is speech, want sound`},
		{name: "mix point cue without a mix point", assets: map[AssetRef]PlanAsset{{"station", "opener"}: sound("o.wav"), {"station_voice", "jingle"}: sound("j.wav")},
			wantErr: "bed: lead-in uses the mix point"},
		{name: "backtime without a recorded ending", edit: func(f *models.Format) { f.Bed.End = "backtime" },
			assets:  map[AssetRef]PlanAsset{{"station", "opener"}: sound("o.wav"), {"station_voice", "jingle"}: {File: "j.wav", Kind: "sound", MixPoint: new(1.0)}},
			wantErr: "bed: backtime needs a recorded ending"},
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
			plan, err := buildPlan(&format, []PlanStory{{11, "11.wav"}, {22, "22.wav"}}, tt.assets, 1)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := describePlan(t, plan); got != tt.want {
				t.Errorf("plan = %s\nwant   %s", got, tt.want)
			}
		})
	}
}

// describePlan lists each element as id@offset, stories with their ID, then
// the bed's anchors, lead-in and fade.
func describePlan(t *testing.T, plan *BulletinPlan) string {
	t.Helper()
	var parts []string
	for _, e := range plan.Elements {
		id := e.ID
		if e.Type == models.ElementStory {
			id = fmt.Sprintf("%s:%d", id, e.Story.ID)
		}
		if (e.Asset == nil) != (e.Type == models.ElementStory || e.Type == models.ElementGap) {
			t.Errorf("%s: asset = %v", e.ID, e.Asset)
		}
		parts = append(parts, fmt.Sprintf("%s@%g", id, e.Offset))
	}
	if b := plan.Bed; b != nil {
		parts = append(parts, fmt.Sprintf("bed[%d..%d lead=%g fade=%g]", b.First, b.Last, b.LeadIn, b.FadeSeconds))
	}
	return strings.Join(parts, " ")
}

func TestBuildPlanNeedsOneStoryPerBlock(t *testing.T) {
	format := &models.Format{Version: 1, Elements: []models.FormatElement{{ID: "s1", Type: models.ElementStory}}}
	if _, err := buildPlan(format, []PlanStory{{1, "1.wav"}, {2, "2.wav"}}, nil, 1); err == nil {
		t.Fatal("want an error for two stories in one story block")
	}
}
