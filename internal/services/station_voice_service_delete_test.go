package services

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
)

func newDeleteTestService(t *testing.T, row models.StationVoice) (*StationVoiceService, *jingleAudioRepository, *jingleTxManager) {
	t.Helper()
	repo := &jingleAudioRepository{row: row}
	txManager := &jingleTxManager{}
	return &StationVoiceService{
		txManager:        txManager,
		stationVoiceRepo: repo,
		assetRepo:        noAssets{},
		config:           &config.Config{Audio: config.AudioConfig{ProcessedPath: t.TempDir()}},
	}, repo, txManager
}

// noAssets is an owner without assets.
type noAssets struct{}

func (noAssets) Files(context.Context, models.AssetScope, int64) ([]string, error) { return nil, nil }

// A failed upload commit can leave canonical audio that the row never recorded,
// so Delete removes every file of the pair. A file that cannot be removed, here
// a non-empty directory, rolls the delete back until a file is removed.
func TestStationVoiceService_DeleteRemovesUnrecordedFiles(t *testing.T) {
	t.Parallel()
	jingle, intro := models.PartJingle.Filename(1, 2), models.PartIntro.Filename(1, 2)
	outro, other := models.PartOutro.Filename(1, 2), models.PartJingle.Filename(4, 2)
	for stuck, want := range map[string][]string{
		jingle: {intro, jingle, outro, other},
		intro:  {intro, other},
	} {
		service, repo, tx := newDeleteTestService(t, models.StationVoice{ID: 3, StationID: 1, VoiceID: 2})
		dir := service.config.Audio.ProcessedPath
		files := fstest.MapFS{jingle: {}, intro: {}, outro: {}, other: {}, stuck + "/keep": {}}
		delete(files, stuck)
		if err := os.CopyFS(dir, files); err != nil {
			t.Fatal(err)
		}
		wantRollback := stuck == jingle
		err := service.Delete(t.Context(), 3)
		if !repo.deleted || tx.rolledBack != wantRollback || (err != nil) != wantRollback {
			t.Fatalf("stuck %s: Delete = %v, delete called = %v, rollback = %v; want rollback %v",
				stuck, err, repo.deleted, tx.rolledBack, wantRollback)
		}
		if got, err := fs.Glob(os.DirFS(dir), "*"); err != nil || !slices.Equal(got, want) {
			t.Fatalf("stuck %s: files = %v, %v; want %v", stuck, got, err, want)
		}
	}
}

func TestStationVoiceService_DeleteMissingRowIsNotFound(t *testing.T) {
	t.Parallel()
	service, repo, _ := newDeleteTestService(t, models.StationVoice{})

	err := service.Delete(t.Context(), 3)
	if _, ok := errors.AsType[*apperrors.NotFoundError](err); !ok || repo.deleted {
		t.Fatalf("Delete() = %v, deleted = %v; want not found and nothing deleted", err, repo.deleted)
	}
}

func TestStationVoiceService_DeleteCommitFailureIsDatabaseError(t *testing.T) {
	t.Parallel()
	service, _, txManager := newDeleteTestService(t, models.StationVoice{ID: 3, StationID: 1, VoiceID: 2})
	cause := errors.New("connection refused")
	txManager.err = cause

	err := service.Delete(t.Context(), 3)
	dbErr, ok := errors.AsType[*apperrors.DatabaseError](err)
	if !ok || dbErr.Resource != "StationVoice" || dbErr.Operation != apperrors.OpDelete.String() || !errors.Is(err, cause) {
		t.Fatalf("Delete() = %v, want a StationVoice delete database error caused by %v", err, cause)
	}
}
