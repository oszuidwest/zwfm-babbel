package services

import (
	"context"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
)

// inTransaction runs fn in a transaction. fn translates its own errors, which
// are returned untranslated. A failure to begin or commit the transaction is
// translated for resource and op, so it is returned as a DatabaseError.
func inTransaction(ctx context.Context, txManager repository.TxManager, resource string, op apperrors.Operation, fn func(context.Context) error) error {
	var fnErr error
	err := txManager.WithTransaction(ctx, func(txCtx context.Context) error {
		fnErr = fn(txCtx)
		return fnErr
	})
	if fnErr != nil {
		return err
	}
	return apperrors.TranslateRepoError(resource, op, err)
}

// inPublishTransaction is inTransaction for writes that belong to a live file:
// it ignores cancellation of ctx, so a client disconnect cannot undo them, and
// is bounded by audioPublishTimeout.
func inPublishTransaction(ctx context.Context, txManager repository.TxManager, resource string, op apperrors.Operation, fn func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), audioPublishTimeout)
	defer cancel()
	return inTransaction(ctx, txManager, resource, op, fn)
}
