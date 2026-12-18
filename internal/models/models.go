// Package models defines the data models for the Babbel API.
package models

import (
	"fmt"
	"html"
	"time"

	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// Station represents a radio station.
type Station struct {
	ID   int64  `gorm:"primaryKey;autoIncrement" json:"id"`
	Name string `gorm:"size:255;not null;uniqueIndex" json:"name"`
	// Format is the bulletin format, nil until staff set one; the format
	// routes read and write it.
	Format *Format `gorm:"serializer:json" json:"-"`
	// MixVoices lets a bulletin play each story in its own voice; false
	// keeps each bulletin to one voice. A pointer, so a station created
	// without it gets the database default, true.
	MixVoices *bool     `gorm:"not null;default:true" json:"mix_voices"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	StationVoices []StationVoice `gorm:"foreignKey:StationID" json:"-"`
	Bulletins     []Bulletin     `gorm:"foreignKey:StationID" json:"-"`
}

// Story represents a news story with scheduling and audio.
type Story struct {
	ID              int64       `gorm:"primaryKey;autoIncrement" json:"id"`
	Title           string      `gorm:"size:500;not null" json:"title"`
	Text            string      `gorm:"type:text" json:"text"`
	VoiceID         *int64      `gorm:"index" json:"voice_id"`
	AudioFile       string      `gorm:"size:500" json:"audio_file"`
	DurationSeconds *float64    `json:"duration_seconds"`
	Status          StoryStatus `gorm:"size:20;not null;default:'draft';index" json:"status"`
	StartDate       Date        `gorm:"not null;index" json:"start_date"`
	EndDate         Date        `gorm:"not null;index" json:"end_date"`
	Weekdays        Weekdays    `gorm:"not null;default:127;index" json:"weekdays"`
	// IsBreaking takes priority over fair rotation.
	IsBreaking bool               `gorm:"not null;default:false;index" json:"is_breaking"`
	Metadata   *datatypes.JSONMap `gorm:"type:json" json:"metadata,omitempty"`
	// ExternalID and ExternalURL point to the story's origin; only a create sets them.
	ExternalID  *string        `json:"external_id"`
	ExternalURL *string        `json:"external_url"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `gorm:"index" json:"deleted_at"`
	// Revision rises with every recorded change; see StoryETag.
	Revision int64 `gorm:"not null;default:1" json:"revision"`

	Voice *Voice `gorm:"foreignKey:VoiceID" json:"-"`

	VoiceName string `gorm:"-" json:"voice_name,omitempty"`
	AudioURL  string `gorm:"-" json:"audio_url"`
}

// StoryETag is the entity tag of a story at revision: the number in double
// quotes. If-Match compares it as a string, so a weak tag never matches.
func StoryETag(revision int64) string {
	return fmt.Sprintf(`"%d"`, revision)
}

// AfterFind populates computed fields from preloaded relations and normalizes text.
func (s *Story) AfterFind(_ *gorm.DB) error {
	// Stored text may contain HTML entities even though NormalizeText decodes
	// incoming text. Read-time decoding is needed until stored rows are normalized.
	s.Title = html.UnescapeString(s.Title)
	s.Text = html.UnescapeString(s.Text)

	if s.Voice != nil {
		s.VoiceName = s.Voice.Name
	}

	// Always generate an audio URL; the endpoint may return 404 if no file exists.
	s.AudioURL = fmt.Sprintf("/stories/%d/audio", s.ID)

	return nil
}

// Voice represents a text-to-speech voice configuration.
type Voice struct {
	ID                int64     `gorm:"primaryKey;autoIncrement" json:"id"`
	Name              string    `gorm:"size:255;not null;uniqueIndex" json:"name"`
	ElevenLabsVoiceID *string   `gorm:"column:elevenlabs_voice_id;size:255" json:"elevenlabs_voice_id,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`

	Stories       []Story        `gorm:"foreignKey:VoiceID" json:"-"`
	StationVoices []StationVoice `gorm:"foreignKey:VoiceID" json:"-"`
}

// StationVoice represents the many-to-many relationship between stations and voices.
type StationVoice struct {
	ID        int64     `gorm:"primaryKey;autoIncrement" json:"id"`
	StationID int64     `gorm:"not null;uniqueIndex:idx_station_voice" json:"station_id"`
	VoiceID   int64     `gorm:"not null;uniqueIndex:idx_station_voice" json:"voice_id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	Station *Station `gorm:"foreignKey:StationID" json:"-"`
	Voice   *Voice   `gorm:"foreignKey:VoiceID" json:"-"`

	StationName string `gorm:"-" json:"station_name,omitempty"`
	VoiceName   string `gorm:"-" json:"voice_name,omitempty"`
}

// AfterFind populates computed fields from preloaded relations.
func (sv *StationVoice) AfterFind(_ *gorm.DB) error {
	if sv.Station != nil {
		sv.StationName = sv.Station.Name
	}

	if sv.Voice != nil {
		sv.VoiceName = sv.Voice.Name
	}

	return nil
}

// User represents a system user with authentication credentials and role-based permissions.
type User struct {
	ID           int64    `gorm:"primaryKey;autoIncrement" json:"id"`
	Username     string   `gorm:"size:255;not null;uniqueIndex" json:"username"`
	FullName     string   `gorm:"size:255;not null" json:"full_name"`
	PasswordHash string   `gorm:"size:255" json:"-"`
	Email        *string  `gorm:"size:255;uniqueIndex" json:"email"`
	Role         UserRole `gorm:"size:20;not null;default:'viewer';index" json:"role"`
	// VoiceID is the voice the user reads with, if they are a newsreader.
	VoiceID             *int64             `json:"voice_id"`
	SuspendedAt         *time.Time         `json:"suspended_at,omitempty"`
	DeletedAt           gorm.DeletedAt     `gorm:"index" json:"deleted_at"`
	LastLoginAt         *time.Time         `json:"last_login_at"`
	LoginCount          int                `gorm:"not null;default:0" json:"login_count"`
	FailedLoginAttempts int                `gorm:"not null;default:0" json:"-"`
	LockedUntil         *time.Time         `json:"locked_until,omitempty"`
	PasswordChangedAt   *time.Time         `json:"password_changed_at,omitempty"`
	Metadata            *datatypes.JSONMap `gorm:"type:json" json:"metadata,omitempty"`
	CreatedAt           time.Time          `json:"created_at"`
	UpdatedAt           time.Time          `json:"updated_at"`
}

// UserRole represents a user's permission level.
type UserRole string

// RBAC roles.
const (
	RoleAdmin  UserRole = "admin"
	RoleEditor UserRole = "editor"
	RoleViewer UserRole = "viewer"
)

// Bulletin represents a completed audio bulletin generated from multiple stories.
type Bulletin struct {
	ID        int64  `gorm:"primaryKey;autoIncrement" json:"id"`
	StationID int64  `gorm:"not null;index" json:"station_id"`
	Filename  string `gorm:"size:255;not null" json:"filename"`
	// AudioFile is relative to the output directory.
	AudioFile       string  `gorm:"size:500" json:"-"`
	DurationSeconds float64 `gorm:"not null;default:0" json:"duration_seconds"`
	FileSize        int64   `gorm:"not null;default:0" json:"file_size"`
	StoryCount      int     `gorm:"not null;default:0" json:"story_count"`
	// FilePurgedAt is when the audio file was cleaned up (nil means no purge is recorded).
	FilePurgedAt *time.Time         `gorm:"index" json:"file_purged_at,omitempty"`
	Metadata     *datatypes.JSONMap `gorm:"type:json" json:"metadata,omitempty"`
	CreatedAt    time.Time          `gorm:"index" json:"created_at"`

	Station *Station        `gorm:"foreignKey:StationID" json:"-"`
	Stories []BulletinStory `gorm:"foreignKey:BulletinID" json:"-"`

	StationName string `gorm:"-" json:"station_name,omitempty"`
	AudioURL    string `gorm:"-" json:"audio_url,omitempty"`
}

// BulletinJobStatus describes asynchronous bulletin generation progress.
type BulletinJobStatus string

const (
	BulletinJobQueued    BulletinJobStatus = "queued"
	BulletinJobRunning   BulletinJobStatus = "running"
	BulletinJobSucceeded BulletinJobStatus = "succeeded"
	BulletinJobFailed    BulletinJobStatus = "failed"
)

// BulletinJob is a durable asynchronous bulletin-generation request.
type BulletinJob struct {
	ID          int64             `gorm:"primaryKey;autoIncrement" json:"id"`
	StationID   int64             `gorm:"not null;index" json:"station_id"`
	Status      BulletinJobStatus `gorm:"size:20;not null;index" json:"status"`
	Attempt     int               `gorm:"not null;default:0" json:"attempt"`
	BulletinID  *int64            `gorm:"index" json:"bulletin_id"`
	ErrorCode   string            `gorm:"size:100;not null;default:''" json:"error_code,omitempty"`
	ErrorDetail string            `gorm:"size:1000;not null;default:''" json:"error_detail,omitempty"`
	StartedAt   *time.Time        `json:"started_at"`
	CompletedAt *time.Time        `json:"completed_at"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// AfterFind populates computed fields from preloaded relations.
func (b *Bulletin) AfterFind(_ *gorm.DB) error {
	if b.Station != nil {
		b.StationName = b.Station.Name
	}

	// Only generate an audio URL if the file has not been purged.
	if b.FilePurgedAt == nil {
		b.AudioURL = fmt.Sprintf("/bulletins/%d/audio", b.ID)
	}

	return nil
}

// BulletinStory represents the relationship between bulletins and stories with join data.
type BulletinStory struct {
	ID         int64     `gorm:"primaryKey;autoIncrement" json:"id"`
	BulletinID int64     `gorm:"not null;index;uniqueIndex:idx_bulletin_story" json:"bulletin_id"`
	StoryID    int64     `gorm:"not null;index;uniqueIndex:idx_bulletin_story" json:"story_id"`
	StoryOrder int       `gorm:"not null;default:0" json:"story_order"`
	CreatedAt  time.Time `json:"created_at"`

	Bulletin *Bulletin `gorm:"foreignKey:BulletinID" json:"-"`
	Story    *Story    `gorm:"foreignKey:StoryID" json:"-"`
}

// StoryRecording is a story's recording by a voice other than the story's
// own voice, whose recording is the story audio.
type StoryRecording struct {
	StoryID         int64 `gorm:"primaryKey"`
	VoiceID         int64 `gorm:"primaryKey"`
	AudioFile       string
	DurationSeconds float64

	Voice *Voice `gorm:"foreignKey:VoiceID"`
}

// Recording is one voice's recording of a story as the API lists it.
type Recording struct {
	VoiceID   int64  `json:"voice_id"`
	VoiceName string `json:"voice_name"`
	// IsStoryVoice marks the story audio, the recording of the story's voice.
	IsStoryVoice    bool     `json:"is_story_voice"`
	DurationSeconds *float64 `json:"duration_seconds"`
	AudioURL        string   `json:"audio_url"`
}

// MixesVoices reports whether a bulletin of the station may mix voices.
func (s *Station) MixesVoices() bool {
	return s.MixVoices == nil || *s.MixVoices
}

// RosterEntry names the voice that reads a station's bulletins on a weekday,
// 0 being Sunday.
type RosterEntry struct {
	Weekday   int    `json:"weekday"`
	VoiceID   int64  `json:"voice_id"`
	VoiceName string `json:"voice_name"`
}
