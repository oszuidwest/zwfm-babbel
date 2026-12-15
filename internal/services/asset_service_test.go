package services

import (
	"errors"
	"math"
	"slices"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
)

func TestValidateAssetUpload(t *testing.T) {
	t.Parallel()
	sound := func(mix, start, end, fade *float64) AssetUpload {
		return AssetUpload{Kind: models.AssetSound, MixPoint: mix, LoopStart: start, LoopEnd: end, FadeSeconds: fade}
	}
	unknown := math.Inf(1)
	tests := []struct {
		name     string
		upload   AssetUpload
		duration float64
		want     []string // "field:code"
	}{
		{"plain speech", AssetUpload{Kind: models.AssetSpeech}, unknown, nil},
		{"sound with every cue", sound(new(1.0), new(0.5), new(2.0), new(0.0)), 2, nil},
		{"missing kind", AssetUpload{}, unknown, []string{"kind:required"}},
		{"unknown kind", AssetUpload{Kind: "music"}, unknown, []string{"kind:invalid_choice"}},
		{"cue on speech", AssetUpload{Kind: models.AssetSpeech, MixPoint: new(1.0)}, unknown, []string{"mix_point:unsupported"}},
		{"negative cue", sound(new(-0.1), nil, nil, nil), unknown, []string{"mix_point:out_of_range"}},
		{"NaN fade", sound(nil, nil, nil, new(math.NaN())), unknown, []string{"fade_seconds:out_of_range"}},
		{"fade above its column", sound(nil, nil, nil, new(1000.0)), unknown, []string{"fade_seconds:out_of_range"}},
		{"mix point past the end", sound(new(2.5), nil, nil, nil), 2, []string{"mix_point:out_of_range"}},
		{"loop end past the end", sound(nil, new(0.5), new(2.5), nil), 2, []string{"loop_end:out_of_range"}},
		{"loop start alone", sound(nil, new(0.5), nil, nil), unknown, []string{"loop_end:required"}},
		{"loop end alone", sound(nil, nil, new(0.5), nil), unknown, []string{"loop_start:required"}},
		{"empty loop", sound(nil, new(1.0), new(1.0), nil), unknown, []string{"loop_end:out_of_range"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateAssetUpload(tt.upload, tt.duration)
			var got []string
			if v, ok := errors.AsType[*apperrors.ValidationError](err); ok {
				for _, fe := range v.Errors {
					got = append(got, fe.Field+":"+fe.Code)
				}
			} else if err != nil {
				t.Fatalf("validateAssetUpload() = %v, want a validation error", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("validateAssetUpload() = %v, want %v", got, tt.want)
			}
		})
	}
}
