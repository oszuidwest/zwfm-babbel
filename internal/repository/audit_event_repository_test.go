package repository

import (
	"errors"
	"testing"
)

func TestAuditEventRepository_List_ReturnsQueryErrorsUnwrapped(t *testing.T) {
	t.Parallel()
	repo := NewAuditEventRepository(dryRunDB(t))

	// These field names mimic MySQL error text, which ParseDBError matches by
	// substring and would turn into the spurious sentinel.
	tests := []struct {
		name     string
		query    *ListQuery
		spurious error
	}{
		{
			name:     "filter field mimics a missing table",
			query:    &ListQuery{Filters: []FilterCondition{{Field: "no such table: x", Operator: FilterEquals, Values: []string{"1"}}}},
			spurious: ErrSchemaUnavailable,
		},
		{
			name:     "sort field mimics a duplicate entry",
			query:    &ListQuery{Sort: []SortField{{Field: "Duplicate entry", Direction: SortAsc}}},
			spurious: ErrDuplicateKey,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := repo.List(t.Context(), tt.query, []string{"story"}, false)
			var unknown *UnknownFieldError
			if !errors.As(err, &unknown) {
				t.Errorf("got %v, want UnknownFieldError", err)
			}
			if errors.Is(err, tt.spurious) {
				t.Errorf("got %v, want no %v classification", err, tt.spurious)
			}
		})
	}
}
