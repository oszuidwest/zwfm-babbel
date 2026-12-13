package services

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// segmentRepository holds one station-voice row whose intro or outro only
// queries inside the transaction can record.
type segmentRepository struct {
	stationVoiceRepository
	row      *models.StationVoice
	segment  models.Segment
	file     string
	duration *float64
	updated  bool
}

func (r *segmentRepository) GetForUpdate(ctx context.Context, id int64) (*models.StationVoice, error) {
	if ctx.Value(jingleTxKey{}) == nil {
		return nil, errors.New("GetForUpdate ran outside the transaction")
	}
	if r.row == nil || r.row.ID != id {
		return nil, repository.ErrNotFound
	}
	row := *r.row
	return &row, nil
}

func (r *segmentRepository) UpdateSegment(ctx context.Context, _ int64, segment models.Segment, file string, duration *float64) error {
	if ctx.Value(jingleTxKey{}) == nil {
		return errors.New("UpdateSegment ran outside the transaction")
	}
	r.segment, r.file, r.duration, r.updated = segment, file, duration, true
	return nil
}

func newSegmentTestService(t *testing.T) (*StationVoiceService, *segmentRepository, *models.StationVoice) {
	t.Helper()
	repo := &segmentRepository{}
	service, stationVoice := newJingleTestService(t, repo)
	row := *stationVoice
	repo.row = &row
	return service, repo, stationVoice
}

func TestStationVoiceService_SegmentPublishesSpeechAudio(t *testing.T) {
	t.Parallel()
	for _, segment := range []models.Segment{models.SegmentIntro, models.SegmentOutro} {
		t.Run(string(segment), func(t *testing.T) {
			t.Parallel()
			service, repo, stationVoice := newSegmentTestService(t)
			input := lavfiFixture(t, service.config.Audio.FFmpegPath, "sine=frequency=880:duration=2")

			if err := service.ProcessSegment(t.Context(), stationVoice, segment, input); err != nil {
				t.Fatalf("ProcessSegment() = %v", err)
			}
			if repo.segment != segment || repo.file != utils.SegmentFilename(1, 2, segment) {
				t.Fatalf("recorded %s %q, want %s %q", repo.segment, repo.file, segment, utils.SegmentFilename(1, 2, segment))
			}
			if repo.duration == nil || math.Abs(*repo.duration-2) > 0.05 {
				t.Fatalf("recorded duration = %v, want 2 s", repo.duration)
			}
			entries, err := os.ReadDir(service.config.Audio.ProcessedPath)
			if err != nil || len(entries) != 1 || entries[0].Name() != utils.SegmentFilename(1, 2, segment) {
				t.Fatalf("processed directory = %v, %v; want only the live %s", entries, err, segment)
			}
		})
	}
}

func TestStationVoiceService_SegmentRejectsSilentUpload(t *testing.T) {
	t.Parallel()
	service, repo, stationVoice := newSegmentTestService(t)
	input := lavfiFixture(t, service.config.Audio.FFmpegPath, "anullsrc=r=48000:cl=mono:d=2")

	err := service.ProcessSegment(t.Context(), stationVoice, models.SegmentOutro, input)
	validation, ok := errors.AsType[*apperrors.ValidationError](err)
	if !ok || len(validation.Errors) != 1 ||
		validation.Errors[0].Field != "outro" || validation.Errors[0].Code != apperrors.CodeSilentAudio {
		t.Fatalf("error = %#v, want a ValidationError for outro/%s", err, apperrors.CodeSilentAudio)
	}
	if repo.updated {
		t.Fatal("silent outro was recorded")
	}
}

func TestStationVoiceService_SegmentRefusesChangedPair(t *testing.T) {
	t.Parallel()
	service, repo, stationVoice := newSegmentTestService(t)
	input := lavfiFixture(t, service.config.Audio.FFmpegPath, "sine=frequency=880:duration=1")
	// An Update moved the row after the upload loaded it.
	repo.row.StationID = 4

	err := service.ProcessSegment(t.Context(), stationVoice, models.SegmentIntro, input)
	if conflict, ok := errors.AsType[*apperrors.ConflictError](err); !ok || conflict.Code != "stationvoice.pair_changed" {
		t.Fatalf("ProcessSegment() = %v, want stationvoice.pair_changed conflict", err)
	}
	if repo.updated {
		t.Fatal("intro of a moved pair was recorded")
	}
	entries, err := os.ReadDir(service.config.Audio.ProcessedPath)
	if err != nil || len(entries) != 0 {
		t.Fatalf("processed directory = %v, %v; want empty", entries, err)
	}
}

func TestStationVoiceService_DeleteSegmentRemovesFile(t *testing.T) {
	t.Parallel()
	service, _, txManager := newDeleteTestService(t, nil)
	repo := &segmentRepository{row: &models.StationVoice{ID: 3, StationID: 1, VoiceID: 2, IntroFile: "x"}}
	service.stationVoiceRepo = repo
	intro := utils.SegmentPath(service.config, 1, 2, models.SegmentIntro)
	outro := utils.SegmentPath(service.config, 1, 2, models.SegmentOutro)
	for _, path := range []string{intro, outro} {
		if err := os.WriteFile(path, []byte("speech"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := service.DeleteSegment(t.Context(), 3, models.SegmentIntro); err != nil {
		t.Fatalf("DeleteSegment() = %v", err)
	}
	if repo.segment != models.SegmentIntro || repo.file != "" || repo.duration != nil {
		t.Fatalf("recorded %s %q %v, want the intro cleared", repo.segment, repo.file, repo.duration)
	}
	if _, err := os.Stat(intro); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("intro: %v, want removed", err)
	}
	if _, err := os.Stat(outro); err != nil {
		t.Fatalf("outro: %v, want kept", err)
	}
	if txManager.rolledBack {
		t.Fatal("transaction was rolled back")
	}
}

func TestStationVoiceService_DeleteSegmentRollsBackWhenRemovalFails(t *testing.T) {
	t.Parallel()
	service, _, txManager := newDeleteTestService(t, nil)
	service.stationVoiceRepo = &segmentRepository{row: &models.StationVoice{ID: 3, StationID: 1, VoiceID: 2}}
	// A non-empty directory under the outro's name cannot be removed.
	outro := utils.SegmentPath(service.config, 1, 2, models.SegmentOutro)
	if err := os.MkdirAll(filepath.Join(outro, "keep"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := service.DeleteSegment(t.Context(), 3, models.SegmentOutro); err == nil {
		t.Fatal("DeleteSegment() = nil, want the removal failure")
	}
	if !txManager.rolledBack {
		t.Fatal("transaction was not rolled back")
	}
}

func TestStationVoiceService_DeleteSegmentMissingRowIsNotFound(t *testing.T) {
	t.Parallel()
	service, _, _ := newDeleteTestService(t, nil)
	repo := &segmentRepository{}
	service.stationVoiceRepo = repo

	err := service.DeleteSegment(t.Context(), 3, models.SegmentIntro)
	if _, ok := errors.AsType[*apperrors.NotFoundError](err); !ok || repo.updated {
		t.Fatalf("DeleteSegment() = %v, updated = %v; want not found and nothing changed", err, repo.updated)
	}
}

func TestStationVoiceService_DeleteRemovesSegments(t *testing.T) {
	t.Parallel()
	service, repo, _ := newDeleteTestService(t, &models.StationVoice{ID: 3, StationID: 1, VoiceID: 2})
	for _, segment := range []models.Segment{models.SegmentIntro, models.SegmentOutro} {
		if err := os.WriteFile(utils.SegmentPath(service.config, 1, 2, segment), []byte("speech"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := service.Delete(t.Context(), 3); err != nil {
		t.Fatalf("Delete() = %v", err)
	}
	if !repo.deleted {
		t.Fatal("row was not deleted")
	}
	entries, err := os.ReadDir(service.config.Audio.ProcessedPath)
	if err != nil || len(entries) != 0 {
		t.Fatalf("processed directory = %v, %v; want the intro and outro removed", entries, err)
	}
}

func TestStationVoiceService_UpdateKeepsSegmentWithItsPair(t *testing.T) {
	t.Parallel()
	for _, row := range []models.StationVoice{
		{ID: 3, StationID: 1, VoiceID: 2, IntroFile: "station_1_voice_2_intro.wav"},
		{ID: 3, StationID: 1, VoiceID: 2, OutroFile: "station_1_voice_2_outro.wav"},
	} {
		service, _, _ := newDeleteTestService(t, &row)
		stationID := int64(4)

		_, err := service.Update(t.Context(), 3, &UpdateStationVoiceRequest{StationID: &stationID})
		if conflict, ok := errors.AsType[*apperrors.ConflictError](err); !ok || conflict.Code != "stationvoice.jingle_locked" {
			t.Fatalf("Update() = %v, want stationvoice.jingle_locked conflict", err)
		}
	}
}
