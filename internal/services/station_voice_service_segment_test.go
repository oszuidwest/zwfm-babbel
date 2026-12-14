package services

import (
	"errors"
	"math"
	"os"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

func TestStationVoiceService_SegmentPublishesSpeechAudio(t *testing.T) {
	t.Parallel()
	for _, segment := range []models.StationVoicePart{models.PartIntro, models.PartOutro} {
		t.Run(string(segment), func(t *testing.T) {
			t.Parallel()
			repo := &jingleAudioRepository{}
			service, stationVoice := newJingleTestService(t, repo)
			input := lavfiFixture(t, service.config.Audio.FFmpegPath, "sine=frequency=880:duration=2")

			if err := service.ProcessPart(t.Context(), stationVoice, segment, input); err != nil {
				t.Fatalf("ProcessPart() = %v", err)
			}
			if repo.segment != segment || repo.file != segment.Filename(1, 2) {
				t.Fatalf("recorded %s %q, want %s %q", repo.segment, repo.file, segment, segment.Filename(1, 2))
			}
			if repo.duration == nil || math.Abs(*repo.duration-2) > 0.05 {
				t.Fatalf("recorded duration = %v, want 2 s", repo.duration)
			}
			entries, err := os.ReadDir(service.config.Audio.ProcessedPath)
			if err != nil || len(entries) != 1 || entries[0].Name() != segment.Filename(1, 2) {
				t.Fatalf("processed directory = %v, %v; want only the live %s", entries, err, segment)
			}
		})
	}
}

func TestStationVoiceService_SegmentRejectsSilentUpload(t *testing.T) {
	t.Parallel()
	for _, segment := range []models.StationVoicePart{models.PartIntro, models.PartOutro} {
		repo := &jingleAudioRepository{}
		service, stationVoice := newJingleTestService(t, repo)
		input := lavfiFixture(t, service.config.Audio.FFmpegPath, "anullsrc=r=48000:cl=mono:d=2")

		err := service.ProcessPart(t.Context(), stationVoice, segment, input)
		validation, ok := errors.AsType[*apperrors.ValidationError](err)
		if !ok || len(validation.Errors) != 1 ||
			validation.Errors[0].Field != string(segment) || validation.Errors[0].Code != apperrors.CodeSilentAudio {
			t.Fatalf("error = %#v, want a ValidationError for %s/%s", err, segment, apperrors.CodeSilentAudio)
		}
		if repo.updated {
			t.Fatalf("silent %s was recorded", segment)
		}
	}
}

func TestStationVoiceService_DeleteSegmentRemovesFile(t *testing.T) {
	t.Parallel()
	service, repo, _ := newDeleteTestService(t, models.StationVoice{ID: 3, StationID: 1, VoiceID: 2, IntroFile: "x"})
	intro := utils.StationVoicePath(service.config, 1, 2, models.PartIntro)
	outro := utils.StationVoicePath(service.config, 1, 2, models.PartOutro)
	for _, path := range []string{intro, outro} {
		if err := os.WriteFile(path, []byte("speech"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := service.DeleteSegment(t.Context(), 3, models.PartIntro); err != nil {
		t.Fatalf("DeleteSegment() = %v", err)
	}
	if repo.segment != models.PartIntro || repo.file != "" || repo.duration != nil || repo.deleted {
		t.Fatalf("recorded %s %q %v, deleted = %v; want the intro cleared and the row kept", repo.segment, repo.file, repo.duration, repo.deleted)
	}
	if _, err := os.Stat(intro); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("intro: %v, want removed", err)
	}
	if _, err := os.Stat(outro); err != nil {
		t.Fatalf("outro: %v, want kept", err)
	}
}

func TestStationVoiceService_UpdateKeepsSegmentWithItsPair(t *testing.T) {
	t.Parallel()
	for _, row := range []models.StationVoice{
		{ID: 3, StationID: 1, VoiceID: 2, IntroFile: "station_1_voice_2_intro.wav"},
		{ID: 3, StationID: 1, VoiceID: 2, OutroFile: "station_1_voice_2_outro.wav"},
	} {
		service, _, _ := newDeleteTestService(t, row)
		stationID := int64(4)

		_, err := service.Update(t.Context(), 3, &repository.StationVoiceUpdate{StationID: &stationID})
		if conflict, ok := errors.AsType[*apperrors.ConflictError](err); !ok || conflict.Code != "stationvoice.jingle_locked" {
			t.Fatalf("Update() = %v, want stationvoice.jingle_locked conflict", err)
		}
	}
}
