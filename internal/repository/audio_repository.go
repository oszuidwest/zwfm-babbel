package repository

import (
	"context"
	"fmt"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/gorm"
)

// AudioRepository defines the interface for audio file path lookups.
// This provides a safe way to look up file paths from various tables
// without exposing raw SQL to handlers.
type AudioRepository interface {
	// GetFilePath returns the stored audio filename from an allowed source, or
	// ErrNotFound when the row has no servable audio.
	GetFilePath(ctx context.Context, tableName string, id int64) (string, error)
}

// audioRepository implements AudioRepository.
type audioRepository struct {
	db *gorm.DB
}

// NewAudioRepository returns an audio repository backed by db.
func NewAudioRepository(db *gorm.DB) AudioRepository {
	return &audioRepository{db: db}
}

// audioSource names the table and column of a stored audio filename, and the
// extra condition under which a row's audio is still served.
type audioSource struct {
	table, column, scope string
}

// allowedTables maps the sources that can be queried for audio files:
// stories, bulletins and every station-voice part. This whitelist prevents
// SQL injection via table and column names.
var allowedTables = func() map[string]audioSource {
	sources := map[string]audioSource{
		"stories":   {table: "stories", column: "audio_file"},                                    // Soft-deleted stories keep trash previews.
		"bulletins": {table: "bulletins", column: "audio_file", scope: "file_purged_at IS NULL"}, // A purge keeps audio_file.
	}
	for _, part := range models.StationVoiceParts {
		sources[string(part)] = audioSource{table: "station_voices", column: part.FileColumn()}
	}
	return sources
}()

// GetFilePath returns the stored audio filename for id.
// The source name must be present in allowedTables because GORM cannot
// parameterize SQL identifiers.
func (r *audioRepository) GetFilePath(ctx context.Context, tableName string, id int64) (string, error) {
	source, ok := allowedTables[tableName]
	if !ok {
		return "", fmt.Errorf("table %s is not allowed for audio lookups", tableName)
	}

	var filePath *string
	query := r.db.WithContext(ctx).
		Table(source.table).
		Select(source.column).
		Where("id = ?", id)
	if source.scope != "" {
		query = query.Where(source.scope)
	}
	err := query.Scan(&filePath).Error

	if err != nil {
		return "", ParseDBError(err)
	}

	if filePath == nil || *filePath == "" {
		return "", ErrNotFound
	}

	return *filePath, nil
}
