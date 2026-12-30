package repository

import (
	"context"

	"gorm.io/gorm"
)

// GormRepository provides shared primary-key operations for model repositories.
type GormRepository[T any] struct {
	db *gorm.DB
}

// NewGormRepository returns a generic repository backed by db.
func NewGormRepository[T any](db *gorm.DB) *GormRepository[T] {
	return &GormRepository[T]{db: db}
}

// GetByID retrieves a record by its primary key.
func (r *GormRepository[T]) GetByID(ctx context.Context, id int64) (*T, error) {
	return r.GetByIDWithJoins(ctx, id)
}

// Exists reports whether a record with the given ID exists.
func (r *GormRepository[T]) Exists(ctx context.Context, id int64) (bool, error) {
	var count int64
	var model T
	db := DBFromContext(ctx, r.db)
	err := db.WithContext(ctx).Model(&model).Where("id = ?", id).Count(&count).Error
	if err != nil {
		return false, ParseDBError(err)
	}
	return count > 0, nil
}

// Delete removes a record by its primary key.
// For models with gorm.DeletedAt, this performs a soft delete.
func (r *GormRepository[T]) Delete(ctx context.Context, id int64) error {
	var model T
	db := DBFromContext(ctx, r.db)
	result := db.WithContext(ctx).Delete(&model, id)
	if result.Error != nil {
		return ParseDBError(result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// Trashed values accepted by [ApplySoftDeleteFilter].
const (
	TrashedOnly = "only"
	TrashedWith = "with"
)

// ApplySoftDeleteFilter applies soft delete filtering to a query based on the trashed parameter.
// - "" (default): only non-deleted records (GORM default behavior)
// - "only": only soft-deleted records
// - "with": include all records regardless of deletion status.
func ApplySoftDeleteFilter(db *gorm.DB, trashed string) *gorm.DB {
	switch trashed {
	case TrashedOnly:
		return db.Unscoped().Where("deleted_at IS NOT NULL")
	case TrashedWith:
		return db.Unscoped()
	default:
		return db // empty - use GORM's default soft delete filtering
	}
}

// UpdateByID updates a record by its primary key with the provided updates.
// The updates parameter can be a struct or map[string]any.
func (r *GormRepository[T]) UpdateByID(ctx context.Context, id int64, updates any) error {
	db := DBFromContext(ctx, r.db)
	result := db.WithContext(ctx).Model(new(T)).Where("id = ?", id).Updates(updates)
	if result.Error != nil {
		return ParseDBError(result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// GetByIDWithJoins loads a record and joins the named GORM relations.
func (r *GormRepository[T]) GetByIDWithJoins(ctx context.Context, id int64, joins ...string) (*T, error) {
	var result T
	db := DBFromContext(ctx, r.db)
	query := db.WithContext(ctx)
	for _, j := range joins {
		query = query.Joins(j)
	}
	if err := query.First(&result, id).Error; err != nil {
		return nil, ParseDBError(err)
	}
	return &result, nil
}
