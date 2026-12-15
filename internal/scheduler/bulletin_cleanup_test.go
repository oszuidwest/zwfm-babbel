package scheduler

import (
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
)

// An unreadable output directory is a cleanup failure, which the runner logs.
func TestCleanOrphanedFilesReturnsReadError(t *testing.T) {
	service := &BulletinCleanupService{config: &config.Config{Audio: config.AudioConfig{OutputPath: t.TempDir() + "/missing"}}}
	if _, _, err := service.cleanOrphanedFiles(t.Context()); err == nil {
		t.Fatal("cleanOrphanedFiles error = nil, want the read error")
	}
}
