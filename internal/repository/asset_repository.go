package repository

import (
	"context"
	"errors"
	"fmt"

	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// assetTable names the asset table of a scope, its owner column and the
// owner's table. The fixed names keep SQL identifiers out of requests.
type assetTable struct {
	table, owner, ownerTable string
}

var assetTables = map[models.AssetScope]assetTable{
	models.AssetScopeStation:      {table: "station_assets", owner: "station_id", ownerTable: "stations"},
	models.AssetScopeStationVoice: {table: "station_voice_assets", owner: "station_voice_id", ownerTable: "station_voices"},
}

// AssetRepository stores the assets of stations and station-voices.
type AssetRepository struct {
	db *gorm.DB
}

// NewAssetRepository returns an asset repository backed by db.
func NewAssetRepository(db *gorm.DB) *AssetRepository {
	return &AssetRepository{db: db}
}

func (r *AssetRepository) tableOf(scope models.AssetScope) (assetTable, error) {
	t, ok := assetTables[scope]
	if !ok {
		return assetTable{}, fmt.Errorf("unknown asset scope %q", scope)
	}
	return t, nil
}

// owned returns a query on the assets of ownerID in scope.
func (r *AssetRepository) owned(ctx context.Context, scope models.AssetScope, ownerID int64) (*gorm.DB, error) {
	t, err := r.tableOf(scope)
	if err != nil {
		return nil, err
	}
	return DBFromContext(ctx, r.db).WithContext(ctx).Table(t.table).Where(t.owner+" = ?", ownerID), nil
}

// OwnerExists reports whether the owner ownerID in scope exists.
func (r *AssetRepository) OwnerExists(ctx context.Context, scope models.AssetScope, ownerID int64) (bool, error) {
	err := r.findOwner(ctx, scope, ownerID, "")
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// LockOwner locks the owner row of ownerID in scope for update, so asset
// writes of one owner run one after the other. It returns ErrNotFound for a
// missing owner. The caller must use a transaction.
func (r *AssetRepository) LockOwner(ctx context.Context, scope models.AssetScope, ownerID int64) error {
	return r.findOwner(ctx, scope, ownerID, clause.LockingStrengthUpdate)
}

// ShareOwner locks the owner row of ownerID in scope in share mode, which
// keeps asset writes out until the transaction ends but still lets other
// rows reference the owner. It returns ErrNotFound for a missing owner. The
// caller must use a transaction.
func (r *AssetRepository) ShareOwner(ctx context.Context, scope models.AssetScope, ownerID int64) error {
	return r.findOwner(ctx, scope, ownerID, clause.LockingStrengthShare)
}

// findOwner returns ErrNotFound when the owner is missing, and locks its row
// with strength unless that is empty.
func (r *AssetRepository) findOwner(ctx context.Context, scope models.AssetScope, ownerID int64, strength string) error {
	t, err := r.tableOf(scope)
	if err != nil {
		return err
	}
	query := DBFromContext(ctx, r.db).WithContext(ctx).Table(t.ownerTable).Select("id").Where("id = ?", ownerID)
	if strength != "" {
		query = query.Clauses(clause.Locking{Strength: strength})
	}
	var ids []int64
	if err := query.Scan(&ids).Error; err != nil {
		return ParseDBError(err)
	}
	if len(ids) == 0 {
		return ErrNotFound
	}
	return nil
}

// List returns the assets of ownerID in scope, ordered by slot.
func (r *AssetRepository) List(ctx context.Context, scope models.AssetScope, ownerID int64) ([]models.Asset, error) {
	query, err := r.owned(ctx, scope, ownerID)
	if err != nil {
		return nil, err
	}
	assets := []models.Asset{}
	if err := query.Order("slot").Find(&assets).Error; err != nil {
		return nil, ParseDBError(err)
	}
	return assets, nil
}

// ResolveAsset returns the asset in slot of ownerID in scope, or ErrNotFound.
func (r *AssetRepository) ResolveAsset(ctx context.Context, scope models.AssetScope, ownerID int64, slot string) (*models.Asset, error) {
	query, err := r.owned(ctx, scope, ownerID)
	if err != nil {
		return nil, err
	}
	var asset models.Asset
	if err := query.Where("slot = ?", slot).Take(&asset).Error; err != nil {
		return nil, ParseDBError(err)
	}
	return &asset, nil
}

// Files returns the stored filenames of every asset of ownerID in scope.
func (r *AssetRepository) Files(ctx context.Context, scope models.AssetScope, ownerID int64) ([]string, error) {
	query, err := r.owned(ctx, scope, ownerID)
	if err != nil {
		return nil, err
	}
	var files []string
	if err := query.Pluck("file", &files).Error; err != nil {
		return nil, ParseDBError(err)
	}
	return files, nil
}

// Save stores asset in its slot of ownerID in scope, replacing the row with
// existingID when it is not zero.
func (r *AssetRepository) Save(ctx context.Context, scope models.AssetScope, ownerID, existingID int64, asset *models.Asset) error {
	t, err := r.tableOf(scope)
	if err != nil {
		return err
	}
	columns := map[string]any{
		"kind":             asset.Kind,
		"file":             asset.File,
		"duration_seconds": asset.DurationSeconds,
		"mix_point":        asset.MixPoint,
		"loop_start":       asset.LoopStart,
		"loop_end":         asset.LoopEnd,
		"fade_seconds":     asset.FadeSeconds,
	}
	db := DBFromContext(ctx, r.db).WithContext(ctx).Table(t.table)
	if existingID != 0 {
		return ParseDBError(db.Where("id = ?", existingID).Updates(columns).Error)
	}
	columns[t.owner] = ownerID
	columns["slot"] = asset.Slot
	return ParseDBError(db.Create(columns).Error)
}

// Delete removes the asset in slot of ownerID in scope, or returns
// ErrNotFound.
func (r *AssetRepository) Delete(ctx context.Context, scope models.AssetScope, ownerID int64, slot string) error {
	query, err := r.owned(ctx, scope, ownerID)
	if err != nil {
		return err
	}
	result := query.Where("slot = ?", slot).Delete(&models.Asset{})
	if result.Error != nil {
		return ParseDBError(result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}
