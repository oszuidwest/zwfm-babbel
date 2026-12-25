//go:build integration

package database

import (
	"testing"

	"gorm.io/gorm"
)

// GORM's own PrepareStmt option prepares again in every transaction.
func TestNewGormDBPreparesAStatementOnce(t *testing.T) {
	db := openAppDB(t) // One connection, so the session counter covers all.
	for _, want := range []string{"a", "b", "c"} {
		var got string
		if err := db.Transaction(func(tx *gorm.DB) error {
			return tx.Raw("SELECT ?", want).Scan(&got).Error
		}); err != nil || got != want {
			t.Fatalf("got %q, %v, want %q", got, err, want)
		}
	}
	var name string
	var prepared int
	if err := db.Raw("SHOW SESSION STATUS LIKE 'Com_stmt_prepare'").Row().Scan(&name, &prepared); err != nil {
		t.Fatal(err)
	}
	if prepared != 1 {
		t.Errorf("a statement used in 3 transactions was prepared %d times, want once", prepared)
	}
}
