package scheduler

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// processingMinAge must exceed the longest audio conversion. A conversion
// directory's mtime changes only when an entry inside it is created, renamed
// or removed, not while FFmpeg writes its output. The audio service bounds a
// conversion to minutes, so a day leaves a wide margin. Removing a live
// conversion at worst fails that request; the published audio stays as it was.
const processingMinAge = 24 * time.Hour

// processingEntryInfo lets tests remove an entry between ReadDir and its stat.
var processingEntryInfo = fs.DirEntry.Info

// Orphan operations let tests interleave publication with a directory sweep.
var (
	orphanEntryInfo = fs.DirEntry.Info
	orphanRemove    = os.Remove
)

// BulletinCleanupService purges expired audio, abandoned conversions,
// unused asset and recording files and terminal job state while retaining
// bulletins.
type BulletinCleanupService struct {
	repo    *repository.BulletinRepository
	jobs    *repository.BulletinJobRepository
	assets  *repository.AssetRepository
	stories *repository.StoryRepository
	config  *config.Config
	runner  *runner
}

// NewBulletinCleanupService returns a stopped cleanup service.
// Call [BulletinCleanupService.Start] to begin daily purges.
func NewBulletinCleanupService(db *gorm.DB, cfg *config.Config) *BulletinCleanupService {
	s := &BulletinCleanupService{
		repo:    repository.NewBulletinRepository(db),
		jobs:    repository.NewBulletinJobRepository(db),
		assets:  repository.NewAssetRepository(db),
		stories: repository.NewStoryRepository(db),
		config:  cfg,
	}
	s.runner = newRunner("bulletin cleanup service", 24*time.Hour, 5*time.Minute, s.cleanup)
	return s
}

// Start runs cleanup immediately and then every 24 hours in a background
// goroutine.
func (s *BulletinCleanupService) Start() {
	logger.Info("Starting bulletin cleanup service (runs daily)", "retention", s.config.Audio.BulletinRetention)
	s.runner.Start()
}

// Stop gracefully shuts down the cleanup service.
func (s *BulletinCleanupService) Stop() {
	s.runner.Stop()
}

func (s *BulletinCleanupService) cleanup(ctx context.Context) error {
	logger.Info("Running bulletin file cleanup...")

	now := time.Now()
	processingErr := errors.Join(s.cleanProcessingLeftovers(now), s.cleanInputLeftovers(now), s.cleanAssetLeftovers(ctx, now),
		s.cleanRecordingLeftovers(ctx, now))
	cutoff := now.Add(-s.config.Audio.BulletinRetention)
	bulletins, err := s.repo.GetExpiredBulletins(ctx, cutoff)
	if err != nil {
		return errors.Join(processingErr, fmt.Errorf("query expired bulletins: %w", err))
	}
	stats, purgeErr := s.purgeExpiredBulletins(ctx, bulletins)
	orphansRemoved, orphanBytes, orphanErr := s.cleanOrphanedFiles(ctx)

	jobsDeleted, jobsErr := s.jobs.DeleteTerminalBefore(ctx, cutoff)
	if jobsErr != nil {
		jobsErr = fmt.Errorf("prune bulletin job records: %w", jobsErr)
	}

	if stats.count > 0 || orphansRemoved > 0 || jobsDeleted > 0 {
		logger.Info("Bulletin cleanup complete",
			"files_purged", stats.count, "mb_freed", float64(stats.bytesFreed)/1024/1024,
			"orphans_removed", orphansRemoved, "orphan_mb_freed", float64(orphanBytes)/1024/1024,
			"job_records_deleted", jobsDeleted)
	}
	return errors.Join(processingErr, purgeErr, orphanErr, jobsErr)
}

// cleanProcessingLeftovers removes conversion leftovers older than
// processingMinAge that a crash or restart left directly in ProcessedPath:
// per-request "*.processing" directories, and "*.processing.wav" files from
// v0.17.0 and earlier. Symlinks are skipped.
func (s *BulletinCleanupService) cleanProcessingLeftovers(now time.Time) error {
	return sweepOldEntries(s.config.Audio.ProcessedPath, "processed audio", "audio conversion leftover", now, func(entry fs.DirEntry) bool {
		name := entry.Name()
		return strings.HasSuffix(name, utils.ProcessingDirSuffix) && entry.IsDir() ||
			strings.HasSuffix(name, ".processing.wav") && entry.Type().IsRegular()
	})
}

// cleanAssetLeftovers removes regular files older than processingMinAge from
// the assets directory that no asset references: replaced or deleted assets and
// uploads whose commit failed. Asset names are random and never reused, so such
// a file cannot become live again.
func (s *BulletinCleanupService) cleanAssetLeftovers(ctx context.Context, now time.Time) error {
	files, err := s.assets.AllFiles(ctx)
	if err != nil {
		return fmt.Errorf("query asset files: %w", err)
	}
	referenced := make(map[string]bool, len(files))
	for _, file := range files {
		referenced[file] = true
	}
	return sweepOldEntries(s.config.Audio.AssetsPath(), "asset", "asset file", now, func(entry fs.DirEntry) bool {
		return entry.Type().IsRegular() && !referenced[entry.Name()]
	})
}

// cleanRecordingLeftovers removes recording files older than processingMinAge
// that no story recording references: replaced or deleted recordings and
// uploads whose commit failed. Recording names are random and never reused,
// so such a file cannot become live again.
func (s *BulletinCleanupService) cleanRecordingLeftovers(ctx context.Context, now time.Time) error {
	files, err := s.stories.RecordingFiles(ctx)
	if err != nil {
		return fmt.Errorf("query recording files: %w", err)
	}
	referenced := make(map[string]bool, len(files))
	for _, file := range files {
		referenced[file] = true
	}
	return sweepOldEntries(s.config.Audio.ProcessedPath, "processed audio", "recording file", now, func(entry fs.DirEntry) bool {
		name := entry.Name()
		return entry.Type().IsRegular() && strings.HasPrefix(name, utils.RecordingPrefix) && !referenced[name]
	})
}

type purgeStats struct {
	count      int
	bytesFreed int64
}

// purgeExpiredBulletins removes retained files and records independent failures.
func (s *BulletinCleanupService) purgeExpiredBulletins(
	ctx context.Context, bulletins []models.Bulletin,
) (purgeStats, error) {
	var stats purgeStats
	var cleanupErr error

	for i, b := range bulletins {
		if err := ctx.Err(); err != nil {
			return stats, errors.Join(cleanupErr, purgeInterrupted(err, len(bulletins)-i))
		}
		var fileBytes int64
		if b.AudioFile != "" {
			filePath := utils.BulletinPath(s.config, b.AudioFile)
			info, statErr := os.Stat(filePath)
			if statErr != nil && !os.IsNotExist(statErr) {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("stat bulletin %d: %w", b.ID, statErr))
				continue
			}
			if info != nil {
				fileBytes = info.Size()
			}
			if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove bulletin %d: %w", b.ID, err))
				continue
			}
		}
		if err := s.repo.MarkFilePurged(ctx, b.ID); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return stats, errors.Join(cleanupErr, purgeInterrupted(ctxErr, len(bulletins)-i))
			}
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("mark bulletin %d purged: %w", b.ID, err))
			continue
		}
		if b.AudioFile != "" {
			stats.count++
			stats.bytesFreed += fileBytes
		}
	}

	return stats, cleanupErr
}

func purgeInterrupted(err error, remaining int) error {
	return fmt.Errorf("purge interrupted with %d bulletin records remaining: %w", remaining, err)
}

// cleanOrphanedFiles removes files in the output directory that have no matching database record
// and are older than 1 hour (to avoid deleting files currently being generated).
func (s *BulletinCleanupService) cleanOrphanedFiles(ctx context.Context) (int, int64, error) {
	outputDir := s.config.Audio.OutputPath

	entries, err := os.ReadDir(outputDir)
	if err != nil {
		return 0, 0, fmt.Errorf("read output directory %s: %w", outputDir, err)
	}

	if len(entries) == 0 {
		return 0, 0, nil
	}

	knownFiles, err := s.repo.GetAllAudioFiles(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("query recorded bulletin audio files: %w", err)
	}

	knownSet := make(map[string]struct{}, len(knownFiles))
	for _, f := range knownFiles {
		knownSet[f] = struct{}{}
	}

	oneHourAgo := time.Now().Add(-1 * time.Hour)
	var removed int
	var bytesFreed int64
	var cleanupErr error

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		if _, known := knownSet[entry.Name()]; known {
			continue
		}

		fullPath := filepath.Join(outputDir, entry.Name())

		info, err := orphanEntryInfo(entry)
		if errors.Is(err, fs.ErrNotExist) {
			continue // Publication renamed or discarded the candidate after ReadDir.
		}
		if err != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("stat orphan %s: %w", fullPath, err))
			continue
		}
		if info.ModTime().After(oneHourAgo) {
			continue
		}

		fileBytes := info.Size()
		if err := orphanRemove(fullPath); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue // Another owner already removed it; count only our removals.
			}
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove orphan %s: %w", fullPath, err))
			continue
		}

		removed++
		bytesFreed += fileBytes
	}

	return removed, bytesFreed, cleanupErr
}
