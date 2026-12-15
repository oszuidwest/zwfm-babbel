package audio

import (
	"os"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

// The bulletin plays without a jingle that the row does not record, even when
// its file is left behind, without a voice, and when the jingle is no regular file.
func TestStationVoiceFilesSkipUnusableJingle(t *testing.T) {
	service := NewService(&config.Config{Audio: config.AudioConfig{ProcessedPath: t.TempDir()}})
	unrecorded, directory := int64(9), int64(10)
	writeAudioStub(t, utils.StationVoicePath(service.config, 3, unrecorded, models.PartJingle), 1)
	if err := os.Mkdir(utils.StationVoicePath(service.config, 3, directory, models.PartJingle), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, mix := range []repository.BulletinMix{
		{VoiceID: &unrecorded},
		{IntroFile: "intro.wav", OutroFile: "outro.wav"},
		{VoiceID: &directory, JingleFile: "jingle.wav"},
	} {
		if bed, intro, outro := service.stationVoiceFiles(t.TempDir(), 3, mix); bed != "" || intro != "" || outro != "" {
			t.Errorf("%+v: files = %q, %q, %q, want none", mix, bed, intro, outro)
		}
	}
}
