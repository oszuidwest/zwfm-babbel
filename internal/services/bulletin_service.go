package services

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// BulletinServiceDeps contains bulletin generation dependencies.
type BulletinServiceDeps struct {
	TxManager    repository.TxManager
	BulletinRepo *repository.BulletinRepository
	StationRepo  *repository.StationRepository
	StoryRepo    *repository.StoryRepository
	AssetRepo    *repository.AssetRepository
	AudioSvc     *audio.Service
	Config       *config.Config
	Alerts       notify.Alerter
}

// BulletinService generates audio bulletins and exposes bulletin read models.
type BulletinService struct {
	txManager    repository.TxManager
	bulletinRepo *repository.BulletinRepository
	stationRepo  *repository.StationRepository
	storyRepo    *repository.StoryRepository
	assetRepo    *repository.AssetRepository
	audioSvc     *audio.Service
	config       *config.Config
	alerts       notify.Alerter

	// stationLocks serializes generation per station between the job worker
	// and the synchronous automation path.
	stationLocks   map[int64]chan struct{}
	stationLocksMu sync.Mutex
}

// NewBulletinService returns a bulletin service wired to deps.
func NewBulletinService(deps BulletinServiceDeps) *BulletinService {
	return &BulletinService{
		txManager:    deps.TxManager,
		bulletinRepo: deps.BulletinRepo,
		stationRepo:  deps.StationRepo,
		storyRepo:    deps.StoryRepo,
		assetRepo:    deps.AssetRepo,
		audioSvc:     deps.AudioSvc,
		config:       deps.Config,
		alerts:       notify.OrDiscard(deps.Alerts),
		stationLocks: make(map[int64]chan struct{}),
	}
}

// LockStation serializes bulletin generation for one station. It blocks until
// the lock is free or ctx ends; the returned function releases the lock.
// Callers start their generation timeout after acquisition so time spent
// waiting behind another generation does not consume it.
func (s *BulletinService) LockStation(ctx context.Context, stationID int64) (func(), error) {
	s.stationLocksMu.Lock()
	lock, ok := s.stationLocks[stationID]
	if !ok {
		lock = make(chan struct{}, 1)
		s.stationLocks[stationID] = lock
	}
	s.stationLocksMu.Unlock()

	select {
	case lock <- struct{}{}:
		return func() { <-lock }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Create selects today's eligible stories, renders the WAV file, and persists
// the bulletin plus story links for a station. Callers must hold the station
// lock (LockStation).
func (s *BulletinService) Create(ctx context.Context, stationID int64) (*models.Bulletin, error) {
	bulletinID, err := s.create(ctx, stationID, nil)
	if err != nil {
		return nil, err
	}
	return s.GetByID(ctx, bulletinID)
}

// create renders and stores a bulletin and reports the outcome to the
// station's alerts; finalize joins the persistence transaction.
// Callers must hold the station lock (LockStation) so story selection and
// fair-rotation updates never interleave per station.
func (s *BulletinService) create(
	ctx context.Context,
	stationID int64,
	finalize func(context.Context, int64) error,
) (int64, error) {
	id, err := s.build(ctx, stationID, finalize)
	if err == nil {
		s.alerts.Resolve(ctx, formatAlertKey(stationID), fmt.Sprintf("Bulletin format set for station %d", stationID),
			"A bulletin was stored for the station again.")
	}
	s.ReportOutcome(ctx, stationID, err)
	return id, err
}

// build is create without the report, so a panic reports nothing: its
// recovery logs it.
func (s *BulletinService) build(
	ctx context.Context,
	stationID int64,
	finalize func(context.Context, int64) error,
) (int64, error) {
	station, err := s.stationRepo.GetByID(ctx, stationID)
	if err != nil {
		return 0, apperrors.TranslateRepoError("Station", apperrors.OpQuery, err)
	}

	if station.Format == nil {
		return 0, apperrors.NoFormat(stationID)
	}
	blocks := station.Format.StoryBlocks()

	// Hard links need the processed files' filesystem, where the sweep also
	// removes abandoned processing directories.
	dir, cleanup, err := utils.ProcessingDir(s.config.Audio.ProcessedPath, "bulletin")
	if err != nil {
		return 0, apperrors.Audio("Bulletin", "pin", err)
	}
	defer cleanup()

	stories, err := s.selectStories(ctx, station, blocks, dir)
	if err != nil {
		return 0, err
	}

	// Every story block must be filled; a shortage stops before rendering.
	if len(stories) < blocks {
		return 0, apperrors.Shortage(len(stories), blocks)
	}
	s.alerts.Resolve(ctx, shortageAlertKey(stationID), fmt.Sprintf("Enough stories for station %d", stationID),
		fmt.Sprintf("A selection filled all %d story blocks again.", blocks))

	logMixedVoices(stationID, stories)

	stationVoiceID := prepareStoriesForPlayback(stories, rand.Shuffle)
	plan, err := s.resolvePlan(ctx, dir, station, stories, stationVoiceID)
	if err != nil {
		return 0, err
	}

	bulletinPath, totalDuration, err := s.generateBulletinAudio(ctx, station.ID, plan)
	if err != nil {
		return 0, err
	}

	var fileSize int64
	if fi, err := os.Stat(bulletinPath); err == nil {
		fileSize = fi.Size()
	}

	return s.saveBulletinToDatabase(ctx, saveBulletinParams{
		StationID:    stationID,
		BulletinPath: bulletinPath,
		Duration:     totalDuration,
		FileSize:     fileSize,
		Stories:      stories,
	}, finalize)
}

// prepareStoriesForPlayback returns the highest-priority story's
// station-voice, which the bulletin plays, and shuffles playback, so
// breaking stories have no fixed on-air position.
func prepareStoriesForPlayback(stories []repository.BulletinStoryData, shuffle func(int, func(int, int))) int64 {
	stationVoiceID := stories[0].StationVoiceID
	shuffle(len(stories), func(i, j int) {
		stories[i], stories[j] = stories[j], stories[i]
	})
	return stationVoiceID
}

// resolvePlan builds the plan of the station's format from the pinned
// stories in playback order. It pins each referenced asset once, on first
// use: station assets on the station and station-voice assets on
// stationVoiceID. A missing required asset or a wrong kind is a
// bulletin.missing_asset conflict, which raises the station's bulletin alert.
func (s *BulletinService) resolvePlan(
	ctx context.Context, dir string, station *models.Station, stories []repository.BulletinStoryData, stationVoiceID int64,
) (audio.Plan, error) {
	owners := assetOwners{station.ID, stationVoiceID}
	type ref struct {
		scope models.AssetScope
		slot  string
	}
	pinned := map[ref]*models.Asset{}
	resolve := func(scope models.AssetScope, slot string) (*models.Asset, error) {
		if asset, ok := pinned[ref{scope, slot}]; ok {
			return asset, nil
		}
		asset, err := s.pinAsset(ctx, dir, scope, slot, owners.id(scope))
		if err == nil {
			pinned[ref{scope, slot}] = asset
		}
		return asset, err
	}
	paths := make([]string, len(stories))
	for i, story := range stories {
		paths[i] = story.Path
	}
	return buildPlan(station.Format, paths, resolve, owners)
}

// pinAsset resolves the asset in slot of the owner in scope and pins its
// file in dir, with the cues of the same row. It returns nil when there is
// no asset or its file is missing.
func (s *BulletinService) pinAsset(ctx context.Context, dir string, scope models.AssetScope, slot string, owner int64,
) (*models.Asset, error) {
	asset, err := s.assetRepo.ResolveAsset(ctx, scope, owner, slot)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, apperrors.TranslateRepoError("Asset", apperrors.OpQuery, err)
	}
	path := utils.AssetPath(s.config, asset.File)
	pinned, err := audio.Pin(dir, path)
	if errors.Is(err, os.ErrNotExist) {
		logger.Error("Bulletin asset file is missing", "scope", scope, "owner_id", owner,
			"slot", slot, "path", path, "error", err)
		return nil, nil
	}
	if err != nil {
		return nil, apperrors.Audio("Bulletin", "pin", fmt.Errorf("%s asset %q: %w", scope, slot, err))
	}
	asset.File = pinned
	return asset, nil
}

// generateBulletinAudio renders to a temporary file and publishes the completed
// WAV by renaming it, so readers cannot open a partially rendered bulletin. It
// returns the path and the rendered length in seconds.
func (s *BulletinService) generateBulletinAudio(
	ctx context.Context, stationID int64, plan audio.Plan,
) (string, float64, error) {
	timestamp := time.Now()
	bulletinPath := utils.GenerateBulletinPaths(s.config, stationID, timestamp)
	temporaryPath := bulletinPath + ".tmp.wav"
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			logger.Warn("Failed to remove temporary bulletin audio", "path", temporaryPath, "error", err)
		}
	}()

	duration, err := s.audioSvc.CreateBulletin(ctx, plan, temporaryPath)
	if timing, ok := errors.AsType[*audio.TimingError](err); ok {
		return "", 0, apperrors.InvalidTiming(fmt.Sprintf("The format of station %d does not fit its audio: %s", stationID, timing.Reason))
	}
	if err != nil {
		return "", 0, apperrors.Audio("Bulletin", "generate", err)
	}
	if err := os.Rename(temporaryPath, bulletinPath); err != nil {
		return "", 0, apperrors.Audio("Bulletin", "publish", err)
	}

	return bulletinPath, duration, nil
}

type saveBulletinParams struct {
	StationID    int64
	BulletinPath string
	Duration     float64
	FileSize     int64
	Stories      []repository.BulletinStoryData
}

// saveBulletinToDatabase stores the bulletin and story links atomically.
// Every stored value is generated by the server, so a failure is a server
// failure; only a station or story deleted during generation is a conflict.
// Until the transaction body succeeds no row references the rendered file, so
// any earlier failure, a panic included, removes it. A failed commit may still
// have stored the row, so the file stays; the orphan cleanup removes it if the
// row does not exist.
func (s *BulletinService) saveBulletinToDatabase(
	ctx context.Context,
	params saveBulletinParams,
	finalize func(context.Context, int64) error,
) (int64, error) {
	var bulletinID int64
	written := false
	defer func() {
		if written {
			return
		}
		if err := os.Remove(params.BulletinPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			logger.Warn("Failed to remove unstored bulletin audio", "path", params.BulletinPath, "error", err)
		}
	}()

	err := s.txManager.WithTransaction(ctx, func(txCtx context.Context) error {
		filename := filepath.Base(params.BulletinPath)
		id, err := s.bulletinRepo.Create(txCtx, repository.CreateBulletinParams{
			StationID:  params.StationID,
			Filename:   filename,
			AudioFile:  filename,
			Duration:   params.Duration,
			FileSize:   params.FileSize,
			StoryCount: len(params.Stories),
		})
		if err != nil {
			return err
		}
		bulletinID = id

		storyIDs := make([]int64, len(params.Stories))
		for i, story := range params.Stories {
			storyIDs[i] = story.ID
		}

		if err := s.bulletinRepo.LinkStories(txCtx, bulletinID, storyIDs); err != nil {
			return err
		}
		if finalize != nil {
			if err := finalize(txCtx, bulletinID); err != nil {
				return err
			}
		}

		written = true
		return nil
	})

	if err != nil {
		if written {
			// The HTTP handler logs the cause; name the kept file there.
			err = fmt.Errorf("bulletin audio %s rendered but commit failed: %w", params.BulletinPath, err)
		}
		if errors.Is(err, repository.ErrForeignKeyViolation) {
			return 0, apperrors.TranslateRepoError("Bulletin", apperrors.OpCreate, err)
		}
		return 0, apperrors.Database("Bulletin", apperrors.OpCreate.String(), err)
	}
	return bulletinID, nil
}

// bulletinAlertKey is the alert of a station whose bulletin request ended
// without a bulletin: a failed database or audio step, or a bulletin file that
// cannot be served. A stored or served bulletin resolves it.
func bulletinAlertKey(stationID int64) string {
	return fmt.Sprintf("bulletin:station:%d", stationID)
}

// formatAlertKey is the alert of a station without a format. A stored
// bulletin resolves it; a served one does not.
func formatAlertKey(stationID int64) string {
	return fmt.Sprintf("bulletin_format:%d", stationID)
}

// shortageAlertKey is the alert of a station with fewer playable stories than
// story blocks. A selection that fills every block resolves it.
func shortageAlertKey(stationID int64) string {
	return fmt.Sprintf("bulletin_shortage:%d", stationID)
}

// voiceAlertKey is the alert of a station that keeps each bulletin to one
// voice, whose rostered voice recorded too few stories, so another voice
// reads. A bulletin read by the rostered voice, a day the roster names no
// voice for, or mixing voices again resolves it.
func voiceAlertKey(stationID int64) string {
	return fmt.Sprintf("bulletin_voice:%d", stationID)
}

// breakingAlertKey is the alert of a station that keeps each bulletin to one
// voice, whose bulletin leaves out breaking stories the reading voice did not
// record. A bulletin that leaves out none resolves it: the voice recorded
// them, they stopped being breaking or scheduled, or the station mixes
// voices again.
func breakingAlertKey(stationID int64) string {
	return fmt.Sprintf("bulletin_breaking:%d", stationID)
}

// ForgetStation resolves the alerts of a deleted station, which no later
// bulletin can resolve.
func (s *BulletinService) ForgetStation(ctx context.Context, stationID int64) {
	for _, key := range []string{bulletinAlertKey(stationID), formatAlertKey(stationID), shortageAlertKey(stationID), voiceAlertKey(stationID),
		breakingAlertKey(stationID)} {
		s.alerts.Resolve(ctx, key, fmt.Sprintf("Station %d deleted", stationID), "")
	}
}

// ReportUnservable raises the station's bulletin alert for a bulletin file
// that cannot be opened or read.
func (s *BulletinService) ReportUnservable(ctx context.Context, stationID, bulletinID int64, path string, err error) {
	s.alerts.Alert(ctx, notify.Event{
		Key: bulletinAlertKey(stationID), Summary: fmt.Sprintf("Bulletin file is unavailable for station %d", stationID),
		Details: fmt.Sprintf("Bulletin %d for station %d could not be served from %s: %v", bulletinID, stationID, path, err),
	})
}

// ReportOutcome reports how a request for a station's bulletin ended: a
// stored or served bulletin resolves the station's bulletin alert, a database
// or audio failure, a missing asset or a format that does not fit its audio
// raises it. A missing format or a shortage raises its own alert. A client
// error such as an unknown station does neither.
func (s *BulletinService) ReportOutcome(ctx context.Context, stationID int64, err error) {
	if err == nil {
		s.alerts.Resolve(ctx, bulletinAlertKey(stationID), fmt.Sprintf("Bulletins recovered for station %d", stationID),
			"A bulletin was stored or served successfully again.")
		return
	}
	conflict := bulletinConflict(err)
	switch {
	case conflict == nil:
	case conflict.Code == apperrors.CodeBulletinNoStories || conflict.Code == apperrors.CodeBulletinInsufficientStories:
		s.alerts.Alert(ctx, notify.Event{
			Key:     shortageAlertKey(stationID),
			Summary: fmt.Sprintf("Too few stories for station %d: %s", stationID, conflict.Message),
			Details: conflict.Message + ", so no on-air bulletin can be generated for this station.",
		})
		return
	case conflict.Code == apperrors.CodeBulletinNoFormat:
		s.alerts.Alert(ctx, notify.Event{
			Key:     formatAlertKey(stationID),
			Summary: fmt.Sprintf("No bulletin format for station %d", stationID),
			Details: "The station has no bulletin format, so no bulletin can be generated until staff set one.",
		})
		return
	}
	_, dbErr := errors.AsType[*apperrors.DatabaseError](err)
	if !dbErr && !isAudioFailure(err) && conflict == nil {
		return
	}
	// Shutdown or a client cancel is no generation failure, an expired budget
	// is: a commit can then fail with a bare "invalid connection".
	if outcome := resolveJobOutcome(ctx, err); outcome == jobConflict ||
		outcome == jobInterrupted && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return
	}
	details := err.Error()
	if cause := errors.Unwrap(err); cause != nil {
		details += ": " + cause.Error()
	}
	s.alerts.Alert(ctx, notify.Event{
		Key:     bulletinAlertKey(stationID),
		Summary: fmt.Sprintf("Bulletin generation failed for station %d", stationID), Details: details,
	}) // Immediate: an hourly station cannot reach a short-window threshold.
}

// GetLatest loads the most recent unpurged bulletin for a station.
// When maxAge is non-nil, only bulletins from the current local day within
// that age are returned.
func (s *BulletinService) GetLatest(
	ctx context.Context, stationID int64, maxAge *time.Duration,
) (*models.Bulletin, error) {
	bulletin, err := s.bulletinRepo.GetLatest(ctx, stationID, maxAge)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Bulletin", apperrors.OpQuery, err)
	}

	return bulletin, nil
}

func (s *BulletinService) selectStories(
	ctx context.Context, station *models.Station, limit int, dir string,
) ([]repository.BulletinStoryData, error) {
	stationID, now := station.ID, time.Now()
	var stories []repository.BulletinStoryData
	var notes voiceNotes
	var err error
	if station.MixesVoices() {
		stories, err = s.storyRepo.GetStoriesForBulletin(ctx, stationID, now, limit)
	} else {
		stories, notes, err = s.selectOneVoice(ctx, stationID, now, limit)
	}
	if err != nil {
		return nil, apperrors.TranslateRepoError("Story", apperrors.OpQuery, err)
	}
	s.raiseOrResolve(ctx, voiceAlertKey(stationID), notes.overruled,
		fmt.Sprintf("Station %d bulletin not read by its rostered voice", stationID),
		fmt.Sprintf("Station %d no longer needs a substitute for its rostered voice", stationID))
	s.raiseOrResolve(ctx, breakingAlertKey(stationID), notes.skipped,
		fmt.Sprintf("Station %d bulletin leaves out breaking stories its voice did not record", stationID),
		fmt.Sprintf("Station %d no longer leaves out breaking stories for missing recordings", stationID))

	stories, err = s.filterStoriesWithMissingAudio(stories, stationID, dir)
	if err != nil {
		return nil, err
	}

	if len(stories) == limit {
		breakingCount := 0
		for _, story := range stories {
			if story.IsBreaking {
				breakingCount++
			}
		}
		if breakingCount == len(stories) {
			logger.Warn("All bulletin slots consumed by breaking stories; non-breaking stories excluded",
				"slot_count", len(stories), "station_id", stationID)
		}
	}

	if len(stories) > 0 {
		storyIDs := make([]int64, len(stories))
		for i, story := range stories {
			storyIDs[i] = story.ID
		}
		logger.Debug("Story selection complete", "story_count", len(stories), "station_id", stationID, "story_ids", storyIDs)
	}

	return stories, nil
}

// voiceNotes explain, for the station's alerts, how a one-voice bulletin
// differs from what the roster and the breaking stories ask; empty when it
// does not.
type voiceNotes struct {
	overruled string // the rostered voice does not read
	skipped   string // breaking stories the reading voice did not record
}

// selectOneVoice selects the stories of a bulletin read by the voice
// pickReader picks, with notes for the station's alerts.
func (s *BulletinService) selectOneVoice(
	ctx context.Context, stationID int64, now time.Time, limit int,
) ([]repository.BulletinStoryData, voiceNotes, error) {
	var notes voiceNotes
	counts, err := s.storyRepo.RecordingCounts(ctx, stationID, now)
	if err != nil {
		return nil, notes, err
	}
	roster, err := s.stationRepo.Roster(ctx, stationID)
	if err != nil {
		return nil, notes, err
	}
	reader, rostered := pickReader(counts, roster, now.Weekday(), limit)
	if rostered != 0 && reader != rostered {
		notes.overruled = fmt.Sprintf("Voice %d reads today's bulletins of station %d according to the roster, but recorded %d of the scheduled stories for %d story blocks. Voice %d, with %d, reads the bulletin instead. Record the stories with the rostered voice to put it on air.",
			rostered, stationID, counts[rostered], limit, reader, counts[reader])
	}
	skipped, err := s.storyRepo.BreakingNotRecordedBy(ctx, stationID, reader, now)
	if err != nil {
		return nil, notes, err
	}
	if len(skipped) > 0 {
		notes.skipped = fmt.Sprintf("Voice %d reads the bulletins of station %d but did not record breaking stories %v, so the bulletin leaves them out. Record them with that voice to put them on air.",
			reader, stationID, skipped)
	}
	stories, err := s.storyRepo.GetStoriesForVoice(ctx, stationID, reader, now, limit)
	return stories, notes, err
}

// raiseOrResolve logs and raises the station alert key with details, or
// resolves it when details is empty.
func (s *BulletinService) raiseOrResolve(ctx context.Context, key, details, summary, recovered string) {
	if details == "" {
		s.alerts.Resolve(ctx, key, recovered, "")
		return
	}
	logger.Warn(summary, "alert", key, "details", details)
	s.alerts.Alert(ctx, notify.Event{Key: key, Summary: summary, Details: details})
}

// pickReader returns the voice that reads a bulletin on weekday, and the
// roster's voice for it or 0. The rostered voice reads when it recorded
// enough stories, by counts, to fill limit story blocks, or no fewer than
// any other voice. Otherwise the voice with the most recordings reads, the
// lowest ID on a tie.
func pickReader(counts map[int64]int, roster []models.RosterEntry, weekday time.Weekday, limit int) (reader, rostered int64) {
	for voiceID, n := range counts {
		if n > counts[reader] || n == counts[reader] && voiceID < reader {
			reader = voiceID
		}
	}
	for _, entry := range roster {
		if entry.Weekday == int(weekday) {
			rostered = entry.VoiceID
		}
	}
	if rostered != 0 && counts[rostered] >= min(limit, counts[reader]) {
		reader = rostered
	}
	return reader, rostered
}

// filterStoriesWithMissingAudio pins each story's recording in dir and skips
// a story whose file is missing, which would abort the entire FFmpeg mix.
// Database eligibility alone does not guarantee a file exists. Too few
// remaining is a shortage; any other pin failure is an audio failure.
func (s *BulletinService) filterStoriesWithMissingAudio(
	stories []repository.BulletinStoryData, stationID int64, dir string,
) ([]repository.BulletinStoryData, error) {
	kept := make([]repository.BulletinStoryData, 0, len(stories))
	for _, story := range stories {
		path := filepath.Join(s.config.Audio.ProcessedPath, story.AudioFile)
		pinned, err := audio.Pin(dir, path)
		if errors.Is(err, os.ErrNotExist) {
			logger.Error("Skipping story with missing audio file during bulletin generation",
				"story_id", story.ID, "station_id", stationID, "path", path, "error", err)
			continue
		}
		if err != nil {
			return nil, apperrors.Audio("Bulletin", "pin", fmt.Errorf("story %d: %w", story.ID, err))
		}
		story.Path = pinned
		kept = append(kept, story)
	}
	return kept, nil
}

// logMixedVoices warns when the selected stories use more than one voice.
func logMixedVoices(stationID int64, stories []repository.BulletinStoryData) {
	var voiceIDs []int64
	for _, story := range stories {
		if !slices.Contains(voiceIDs, story.VoiceID) {
			voiceIDs = append(voiceIDs, story.VoiceID)
		}
	}
	if len(voiceIDs) > 1 {
		logger.Warn("Bulletin uses stories with different voices; the highest-priority story selects the station-voice",
			"station_id", stationID, "voice_ids", voiceIDs)
	}
}

// List retrieves bulletins with pagination, filtering, and sorting.
func (s *BulletinService) List(
	ctx context.Context, query *repository.ListQuery,
) (*repository.ListResult[models.Bulletin], error) {
	result, err := s.bulletinRepo.List(ctx, query)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Bulletin", apperrors.OpQuery, err)
	}
	return result, nil
}

// Exists reports whether a bulletin with the given ID exists.
func (s *BulletinService) Exists(ctx context.Context, id int64) (bool, error) {
	exists, err := s.bulletinRepo.Exists(ctx, id)
	if err != nil {
		return false, apperrors.TranslateRepoError("Bulletin", apperrors.OpQuery, err)
	}
	return exists, nil
}

// GetByID loads a bulletin by ID and translates repository errors.
func (s *BulletinService) GetByID(ctx context.Context, id int64) (*models.Bulletin, error) {
	bulletin, err := s.bulletinRepo.GetByID(ctx, id)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Bulletin", apperrors.OpQuery, err)
	}
	return bulletin, nil
}

// GetBulletinStories retrieves stories included in a specific bulletin with pagination.
func (s *BulletinService) GetBulletinStories(
	ctx context.Context, bulletinID int64, limit, offset int,
) ([]models.BulletinStory, int64, error) {
	stories, total, err := s.bulletinRepo.GetBulletinStories(ctx, bulletinID, limit, offset)
	if err != nil {
		return nil, 0, apperrors.TranslateRepoError("Bulletin", apperrors.OpQuery, err)
	}
	return stories, total, nil
}

// GetStationBulletins retrieves bulletins for a specific station with pagination.
func (s *BulletinService) GetStationBulletins(
	ctx context.Context, stationID int64, query *repository.ListQuery,
) (*repository.ListResult[models.Bulletin], error) {
	result, err := s.bulletinRepo.GetStationBulletins(ctx, stationID, query)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Bulletin", apperrors.OpQuery, err)
	}
	return result, nil
}

// GetStoryBulletinHistory retrieves bulletins that included a specific story.
func (s *BulletinService) GetStoryBulletinHistory(
	ctx context.Context, storyID int64, query *repository.ListQuery,
) (*repository.ListResult[models.Bulletin], error) {
	result, err := s.bulletinRepo.GetStoryBulletinHistory(ctx, storyID, query)
	if err != nil {
		return nil, apperrors.TranslateRepoError("Bulletin", apperrors.OpQuery, err)
	}
	return result, nil
}
