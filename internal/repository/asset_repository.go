package repository

import (
	"context"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AssetRepository stores the assets of stations and station-voices.
type AssetRepository struct {
	db *gorm.DB
}

// NewAssetRepository returns an asset repository backed by db.
func NewAssetRepository(db *gorm.DB) *AssetRepository {
	return &AssetRepository{db: db}
}

// owned returns a query on the assets of ownerID in scope.
func (r *AssetRepository) owned(ctx context.Context, scope models.AssetScope, ownerID int64) *gorm.DB {
	owner := scope.Owner()
	return DBFromContext(ctx, r.db).WithContext(ctx).Table(owner.Table).Where(owner.Column+" = ?", ownerID)
}

// RequireOwner returns ErrNotFound when the owner is missing.
func (r *AssetRepository) RequireOwner(ctx context.Context, scope models.AssetScope, ownerID int64) error {
	return r.findOwner(ctx, scope, ownerID, "")
}

// LockOwner locks the owner row of ownerID in scope for update, so asset
// writes of one owner run one after the other. It returns ErrNotFound for a
// missing owner. The caller must use a transaction.
func (r *AssetRepository) LockOwner(ctx context.Context, scope models.AssetScope, ownerID int64) error {
	return r.findOwner(ctx, scope, ownerID, clause.LockingStrengthUpdate)
}

// findOwner returns ErrNotFound when the owner is missing, and locks its row
// with strength unless that is empty.
func (r *AssetRepository) findOwner(ctx context.Context, scope models.AssetScope, ownerID int64, strength string) error {
	query := DBFromContext(ctx, r.db).WithContext(ctx).Table(scope.Owner().OwnerTable).Select("id").Where("id = ?", ownerID)
	if strength != "" {
		query = query.Clauses(clause.Locking{Strength: strength})
	}
	return ParseDBError(query.Take(new(int64)).Error)
}

// List returns the assets of ownerID in scope, ordered by slot.
func (r *AssetRepository) List(ctx context.Context, scope models.AssetScope, ownerID int64) ([]models.Asset, error) {
	assets := []models.Asset{}
	if err := r.owned(ctx, scope, ownerID).Order("slot").Find(&assets).Error; err != nil {
		return nil, ParseDBError(err)
	}
	return assets, nil
}

// ResolveAsset returns the asset in slot of ownerID in scope, or ErrNotFound.
func (r *AssetRepository) ResolveAsset(ctx context.Context, scope models.AssetScope, ownerID int64, slot string) (*models.Asset, error) {
	var asset models.Asset
	if err := r.owned(ctx, scope, ownerID).Where("slot = ?", slot).Take(&asset).Error; err != nil {
		return nil, ParseDBError(err)
	}
	return &asset, nil
}

// AllFiles returns the stored filenames of every asset of both scopes.
func (r *AssetRepository) AllFiles(ctx context.Context) ([]string, error) {
	var files []string
	err := DBFromContext(ctx, r.db).WithContext(ctx).Raw("SELECT file FROM station_assets UNION ALL SELECT file FROM station_voice_assets").
		Scan(&files).Error
	return files, ParseDBError(err)
}

// Save publishes the slot metadata and reports whether it inserted a row.
func (r *AssetRepository) Save(ctx context.Context, scope models.AssetScope, ownerID int64, asset *models.Asset) (bool, error) {
	owner := scope.Owner()
	columns := map[string]any{
		"kind":             asset.Kind,
		"file":             asset.File,
		"duration_seconds": asset.DurationSeconds,
		"mix_point":        asset.MixPoint,
		"loop_start":       asset.LoopStart,
		"loop_end":         asset.LoopEnd,
		"fade_seconds":     asset.FadeSeconds,
	}
	db := DBFromContext(ctx, r.db).WithContext(ctx).Table(owner.Table)
	updates := clause.Assignments(columns)
	columns[owner.Column] = ownerID
	columns["slot"] = asset.Slot
	result := db.Clauses(clause.OnConflict{DoUpdates: updates}).Create(columns)
	// MySQL counts an insert as one row and a changed duplicate as two.
	// Every replacement has a new file.
	return result.RowsAffected == 1, ParseDBError(result.Error)
}

// Delete removes ownerID's assets in slots, or reports ErrNotFound for none.
func (r *AssetRepository) Delete(ctx context.Context, scope models.AssetScope, ownerID int64, slots ...string) error {
	result := r.owned(ctx, scope, ownerID).Where("slot IN ?", slots).Delete(&models.Asset{})
	if result.Error != nil {
		return ParseDBError(result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// StationVoiceSlots is the asset by slot of one station-voice.
type StationVoiceSlots struct {
	ID        int64
	VoiceName string
	Assets    map[string]*models.Asset
}

// FormatAssets returns the asset by slot of a station and of every
// station-voice a bulletin for it can select, ordered by voice name. The
// assets of station-voices have only their slot, kind and mix point.
func (r *AssetRepository) FormatAssets(ctx context.Context, stationID int64) (map[string]*models.Asset, []StationVoiceSlots, error) {
	assets, err := r.List(ctx, models.AssetScopeStation, stationID)
	if err != nil {
		return nil, nil, err
	}
	station := make(map[string]*models.Asset, len(assets))
	for _, asset := range assets {
		station[asset.Slot] = &asset
	}

	var voiceRows []struct {
		StationVoiceID int64
		Name           string
		models.Asset
	}
	if err := DBFromContext(ctx, r.db).WithContext(ctx).Table("station_voices sv").Select("sv.id AS station_voice_id, v.name, a.slot, a.kind, a.mix_point").
		Joins("JOIN voices v ON v.id = sv.voice_id").
		Joins("LEFT JOIN station_voice_assets a ON a.station_voice_id = sv.id").
		Where("sv.station_id = ?", stationID).Order("v.name, sv.id").
		Scan(&voiceRows).Error; err != nil {
		return nil, nil, ParseDBError(err)
	}
	var voices []StationVoiceSlots
	for _, row := range voiceRows {
		if len(voices) == 0 || voices[len(voices)-1].ID != row.StationVoiceID {
			voices = append(voices, StationVoiceSlots{ID: row.StationVoiceID, VoiceName: row.Name, Assets: map[string]*models.Asset{}})
		}
		if row.Slot != "" {
			voices[len(voices)-1].Assets[row.Slot] = &row.Asset
		}
	}
	return station, voices, nil
}
