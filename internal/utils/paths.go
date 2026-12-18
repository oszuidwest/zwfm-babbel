package utils

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// ProcessingDirSuffix ends the name of every per-request conversion
// directory, so cleanup of abandoned conversions can match on it.
const ProcessingDirSuffix = ".processing"

// StoryFilename returns the canonical processed-audio filename for storyID.
func StoryFilename(storyID int64) string {
	return fmt.Sprintf("story_%d.wav", storyID)
}

// BulletinFilename returns the output filename for a generated station bulletin.
func BulletinFilename(stationID int64, timestamp time.Time) string {
	return fmt.Sprintf("bulletin_%d_%s.wav", stationID, timestamp.Format("20060102_150405.000000000"))
}

// GenerateBulletinPaths returns the absolute write path for a bulletin.
func GenerateBulletinPaths(config *config.Config, stationID int64, timestamp time.Time) string {
	return BulletinPath(config, BulletinFilename(stationID, timestamp))
}

// StoryPath returns the absolute filesystem path for a processed story file.
func StoryPath(config *config.Config, storyID int64) string {
	return filepath.Join(config.Audio.ProcessedPath, StoryFilename(storyID))
}

// AssetPath returns the absolute filesystem path of an asset file.
func AssetPath(config *config.Config, file string) string {
	return filepath.Join(config.Audio.AssetsPath(), file)
}

// NewAssetFilename returns a random asset filename, unique across station
// and station-voice assets.
func NewAssetFilename() string {
	return rand.Text() + ".wav"
}

// RecordingPrefix starts the name of every recording file, so the cleanup can
// tell them from story audio in the processed audio directory.
const RecordingPrefix = "recording_"

// NewRecordingFilename returns a random filename for a voice's recording of
// storyID. A name is never reused, so a replaced file can be removed later.
func NewRecordingFilename(storyID, voiceID int64) string {
	return fmt.Sprintf("%s%d_%d_%s.wav", RecordingPrefix, storyID, voiceID, rand.Text())
}

// BulletinPath returns the absolute filesystem path for a bulletin filename.
func BulletinPath(config *config.Config, filename string) string {
	return filepath.Join(config.Audio.OutputPath, filename)
}

// ProcessingDir creates a "<name>_*.processing" directory in parent and
// returns it, plus a func that removes the directory and logs a failure.
func ProcessingDir(parent, name string) (string, func(), error) {
	dir, err := os.MkdirTemp(parent, name+"_*"+ProcessingDirSuffix)
	if err != nil {
		return "", nil, err
	}
	cleanup := func() {
		if err := os.RemoveAll(dir); err != nil {
			logger.Error("Failed to remove audio processing directory", "path", dir, "error", err)
		}
	}
	return dir, cleanup, nil
}

// ProcessingPath creates a processing directory beside finalPath and returns
// the path inside it to convert to, plus its cleanup. The path keeps
// finalPath's base name, so its extension selects the FFmpeg muxer, and its
// filesystem, so the rename onto finalPath is atomic. A directory per request
// keeps concurrent requests for the same file from overwriting or removing
// each other's output. ProcessingPath creates no file: the converter does, so
// its mode follows the umask.
func ProcessingPath(finalPath, name string) (string, func(), error) {
	dir, cleanup, err := ProcessingDir(filepath.Dir(finalPath), name)
	if err != nil {
		return "", nil, err
	}
	return filepath.Join(dir, filepath.Base(finalPath)), cleanup, nil
}
