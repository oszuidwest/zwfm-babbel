//go:build integration

package database

import (
	"testing"

	"gorm.io/gorm"
)

func TestNewGormDBPreparesAStatementOnce(t *testing.T) {
	err := openAppDB(t).Connection(func(conn *gorm.DB) error {
		for _, want := range []string{"a", "b", "c"} {
			var got string
			if err := conn.Raw("SELECT ?", want).Scan(&got).Error; err != nil || got != want {
				t.Fatalf("got %q, %v, want %q", got, err, want)
			}
		}
		var name string
		var prepared int
		if err := conn.Raw("SHOW SESSION STATUS LIKE 'Com_stmt_prepare'").Row().Scan(&name, &prepared); err != nil {
			return err
		}
		if prepared != 1 {
			t.Errorf("3 uses of a statement prepared it %d times, want once", prepared)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
