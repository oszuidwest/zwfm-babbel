package repository

import (
	"context"
	"fmt"

	"gorm.io/gorm"
)

// AudioRepository defines the interface for audio file path lookups.
// This provides a safe way to look up file paths from various tables
// without exposing raw SQL to handlers.
type AudioRepository interface {
	// GetFilePath returns the stored audio filename from an allowed source, or
	// ErrNotFound when the row has no servable audio. Only stories use voiceID,
	// the voice of the recording.
	GetFilePath(ctx context.Context, tableName string, id, voiceID int64) (string, error)
}

// audioRepository implements AudioRepository.
type audioRepository struct {
	db *gorm.DB
}

// NewAudioRepository returns an audio repository backed by db.
func NewAudioRepository(db *gorm.DB) AudioRepository {
	return &audioRepository{db: db}
}

// GetFilePath returns the stored audio filename for id.
// Only stories and unpurged bulletins have servable audio here.
func (r *audioRepository) GetFilePath(ctx context.Context, tableName string, id, voiceID int64) (string, error) {
	query := r.db.WithContext(ctx).Select("audio_file")
	switch tableName {
	case "stories":
		// Soft-deleted stories keep trash previews.
		query = query.Table("story_recordings").Where("story_id = ? AND voice_id = ?", id, voiceID)
	case "bulletins":
		query = query.Table("bulletins").Where("id = ? AND file_purged_at IS NULL", id)
	default:
		return "", fmt.Errorf("table %s is not allowed for audio lookups", tableName)
	}

	var filePath *string
	err := query.Scan(&filePath).Error

	if err != nil {
		return "", ParseDBError(err)
	}

	if filePath == nil || *filePath == "" {
		return "", ErrNotFound
	}

	return *filePath, nil
}
