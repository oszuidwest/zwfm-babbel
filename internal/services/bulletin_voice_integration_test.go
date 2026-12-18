//go:build integration

package services

import (
	"errors"
	"fmt"
	"math"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
)

// oneVoiceFixture is a format fixture of three stories by the own voice and
// two story blocks, with a second linked voice, the reader, that recorded the
// first two stories. The reader takes two seconds per story, the own voice one.
type oneVoiceFixture struct {
	*formatFixture
	own        int64
	reader     models.Voice
	readerLink models.StationVoice
	voiceKey   string
}

func newOneVoiceFixture(t *testing.T) *oneVoiceFixture {
	t.Helper()
	f := &oneVoiceFixture{formatFixture: newFormatFixture(t, 3)}
	f.setStoryBlocks(t, 2)
	f.own = *f.stories[0].VoiceID
	f.reader = createNamedVoice(t, f.db, t.Name()+"/reader")
	f.readerLink = models.StationVoice{StationID: f.stationID, VoiceID: f.reader.ID}
	if err := f.db.Create(&f.readerLink).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM station_voice_roster WHERE station_id = ?", f.stationID)
		f.db.Where("voice_id = ?", f.reader.ID).Delete(&models.StoryRecording{})
	})
	for _, story := range f.stories[:2] {
		file := fmt.Sprintf("reader_%d.wav", story.ID)
		//nolint:gosec // Test fixture audio from the ffmpeg on PATH.
		if out, err := exec.CommandContext(t.Context(), f.ffmpeg, "-v", "error", "-f", "lavfi", "-i", "sine=frequency=500:duration=2",
			"-ar", "48000", "-ac", "1", "-y", filepath.Join(f.cfg.Audio.ProcessedPath, file)).CombinedOutput(); err != nil {
			t.Fatalf("render recording: %v: %s", err, out)
		}
		if err := f.db.Create(&models.StoryRecording{StoryID: story.ID, VoiceID: f.reader.ID, AudioFile: file, DurationSeconds: 2}).Error; err != nil {
			t.Fatal(err)
		}
	}
	mixVoices := false
	if err := f.stations.Update(t.Context(), f.stationID, t.Name(), &mixVoices); err != nil {
		t.Fatal(err)
	}
	f.voiceKey = fmt.Sprintf("bulletin_voice:%d", f.stationID)
	return f
}

// roster makes voiceID read today.
func (f *oneVoiceFixture) roster(t *testing.T, voiceID int64) {
	t.Helper()
	if err := f.stations.ReplaceRoster(t.Context(), f.stationID, []models.RosterEntry{{Weekday: int(time.Now().Weekday()), VoiceID: voiceID}}); err != nil {
		t.Fatal(err)
	}
}

// played generates a bulletin and returns its stories by ID.
func (f *oneVoiceFixture) played(t *testing.T, wantSeconds float64) []int64 {
	t.Helper()
	bulletin, err := f.service.Create(t.Context(), f.stationID)
	if err != nil {
		t.Fatalf("Create() = %v", err)
	}
	if math.Abs(bulletin.DurationSeconds-wantSeconds) > 0.01 {
		t.Fatalf("duration = %.3f s, want %.3f s", bulletin.DurationSeconds, wantSeconds)
	}
	var ids []int64
	if err := f.db.Model(&models.BulletinStory{}).Where("bulletin_id = ?", bulletin.ID).Order("story_id").Pluck("story_id", &ids).Error; err != nil {
		t.Fatal(err)
	}
	return ids
}

// A station that keeps each bulletin to one voice plays the recordings of
// the rostered voice, and falls back to the voice with the most recordings,
// with an alert, when the rostered voice recorded too few stories.
func TestBulletinService_OneVoice(t *testing.T) {
	f := newOneVoiceFixture(t)
	f.roster(t, f.reader.ID)
	if got, want := f.played(t, 4), []int64{f.stories[0].ID, f.stories[1].ID}; !slices.Equal(got, want) {
		t.Fatalf("rostered reader played %v, want its recordings %v", got, want)
	}
	if slices.Contains(f.alertKeys(), f.voiceKey) || !slices.Contains(f.alerts.resolved, f.voiceKey) {
		t.Fatalf("alerts %v, resolved %v; want %s resolved only", f.alertKeys(), f.alerts.resolved, f.voiceKey)
	}

	// With one recording for two story blocks, the own voice reads instead.
	if err := f.db.Where("story_id = ? AND voice_id = ?", f.stories[1].ID, f.reader.ID).Delete(&models.StoryRecording{}).Error; err != nil {
		t.Fatal(err)
	}
	if got := f.played(t, 2); len(got) != 2 {
		t.Fatalf("fallback played %v, want two stories of the own voice", got)
	}
	if keys := f.alertKeys(); keys[len(keys)-1] != f.voiceKey {
		t.Fatalf("alerts = %v, want %s last", keys, f.voiceKey)
	}

	f.roster(t, f.own)
	f.alerts.resolved = nil
	f.played(t, 2)
	if !slices.Contains(f.alerts.resolved, f.voiceKey) {
		t.Fatalf("resolved = %v, want %s once the rostered voice reads", f.alerts.resolved, f.voiceKey)
	}
}

// A breaking story the reading voice did not record stays out of the
// bulletin and raises the station's breaking alert, which a bulletin that
// leaves out none resolves.
func TestBulletinService_OneVoiceLeavesOutUnrecordedBreaking(t *testing.T) {
	f := newOneVoiceFixture(t)
	f.roster(t, f.reader.ID)
	recorded, unrecorded := f.stories[0].ID, f.stories[2].ID
	setBreaking := func(id int64, breaking bool) {
		t.Helper()
		if err := f.db.Model(&models.Story{}).Where("id = ?", id).Update("is_breaking", breaking).Error; err != nil {
			t.Fatal(err)
		}
	}
	key := fmt.Sprintf("bulletin_breaking:%d", f.stationID)

	setBreaking(recorded, true)
	setBreaking(unrecorded, true)
	if got := f.played(t, 4); slices.Contains(got, unrecorded) || !slices.Contains(got, recorded) {
		t.Fatalf("played %v, want breaking story %d and not %d", got, recorded, unrecorded)
	}
	if i := slices.Index(f.alertKeys(), key); i < 0 || !strings.Contains(f.alerts.events[i].Details, fmt.Sprintf("[%d]", unrecorded)) {
		t.Fatalf("alerts = %+v, want %s naming only story %d", f.alerts.events, key, unrecorded)
	}

	// The recorded breaking story stays breaking; it does not keep the alert.
	setBreaking(unrecorded, false)
	f.alerts.resolved = nil
	f.played(t, 4)
	if !slices.Contains(f.alerts.resolved, key) {
		t.Fatalf("resolved = %v, want %s once no breaking story is left out", f.alerts.resolved, key)
	}
}

// Monitoring counts the recordings of a station's voices: with only the
// reader linked, its two, where the stories' own voice counts none.
func TestStationStatuses_OneVoice(t *testing.T) {
	f := newOneVoiceFixture(t)
	if err := f.db.Where("station_id = ? AND voice_id = ?", f.stationID, f.own).Delete(&models.StationVoice{}).Error; err != nil {
		t.Fatal(err)
	}
	statuses, err := f.stations.Statuses(t.Context(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(statuses, func(s repository.StationStatus) bool { return s.ID == f.stationID }); i < 0 || statuses[i].Eligible != 2 {
		t.Fatalf("statuses = %+v, want 2 eligible stories for station %d", statuses, f.stationID)
	}
}

// The roster keeps its voices linked: it refuses an unlinked voice, a
// weekday given twice and the delete of a rostered station-voice.
func TestStationRoster_Keys(t *testing.T) {
	f := newOneVoiceFixture(t)
	ctx := t.Context()
	f.roster(t, f.reader.ID)
	if err := repository.NewStationVoiceRepository(f.db).Delete(ctx, f.readerLink.ID); !errors.Is(err, repository.ErrForeignKeyViolation) {
		t.Fatalf("deleting a rostered station-voice = %v, want a foreign key violation", err)
	}
	stations := NewStationService(f.stations, repository.NewAssetRepository(f.db))
	unlinked := createNamedVoice(t, f.db, t.Name()+"/unlinked")
	for code, entries := range map[string][]models.RosterEntry{
		apperrors.CodeNotFound:  {{Weekday: 1, VoiceID: unlinked.ID}},
		apperrors.CodeDuplicate: {{Weekday: 1, VoiceID: f.own}, {Weekday: 1, VoiceID: f.reader.ID}},
	} {
		_, err := stations.ReplaceRoster(ctx, f.stationID, entries)
		if validation, ok := errors.AsType[*apperrors.ValidationError](err); !ok || validation.Errors[0].Code != code {
			t.Errorf("ReplaceRoster(%v) = %v, want %s", entries, err, code)
		}
	}
}
