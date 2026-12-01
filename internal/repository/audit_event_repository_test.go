package repository

import (
	"errors"
	"testing"
)

func TestAuditEventRepository_List_ReturnsQueryErrorsUnwrapped(t *testing.T) {
	t.Parallel()
	repo := NewAuditEventRepository(dryRunDB(t))

	// These field names mimic MySQL error text, which ParseDBError matches by substring.
	for _, query := range []*ListQuery{
		{Filters: []FilterCondition{{Field: "no such table: x", Operator: FilterEquals, Values: []string{"1"}}}},
		{Sort: []SortField{{Field: "Duplicate entry", Direction: SortAsc}}},
	} {
		_, err := repo.List(t.Context(), query, []string{"story"}, false)
		var unknown *UnknownFieldError
		if !errors.As(err, &unknown) || errors.Is(err, ErrSchemaUnavailable) || errors.Is(err, ErrDuplicateKey) {
			t.Errorf("%+v: got %v, want an UnknownFieldError and neither sentinel", query, err)
		}
	}
}
