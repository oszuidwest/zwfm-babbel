//go:build integration

package testutil

import (
	"context"
	"errors"
	"os"
	"testing"

	gormmysql "gorm.io/driver/mysql"
	"gorm.io/gorm"
)

// IntegrationDSN returns BABBEL_TEST_DB_DSN. Without it, it fails in CI and
// skips locally.
func IntegrationDSN(t *testing.T) string {
	t.Helper()

	dsn := os.Getenv("BABBEL_TEST_DB_DSN")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("BABBEL_TEST_DB_DSN is required in CI")
		}
		t.Skip("BABBEL_TEST_DB_DSN not set")
	}
	return dsn
}

// OpenIntegrationDB opens the database named by BABBEL_TEST_DB_DSN and closes
// it on cleanup. Without a DSN it fails in CI and skips locally.
func OpenIntegrationDB(t *testing.T) *gorm.DB {
	t.Helper()

	db, err := gorm.Open(gormmysql.Open(IntegrationDSN(t)), &gorm.Config{SkipDefaultTransaction: true})
	if err != nil {
		t.Fatalf("gorm.Open(): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	t.Cleanup(func() {
		if err := sqlDB.Close(); err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("close db: %v", err)
		}
	})
	return db
}

// OpenIntegrationTx is OpenIntegrationDB with a transaction that is rolled
// back after the test, so writes leave no data.
func OpenIntegrationTx(t *testing.T) *gorm.DB {
	t.Helper()

	tx := OpenIntegrationDB(t).Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	t.Cleanup(func() {
		if err := tx.Rollback().Error; err != nil {
			t.Error(err)
		}
	})
	return tx
}

// RejectAuditWrites fails every audit_events insert on db with the current err().
func RejectAuditWrites(t *testing.T, db *gorm.DB, err func() error) {
	t.Helper()
	if regErr := db.Callback().Create().Before("gorm:create").Register("test:reject_audit", func(tx *gorm.DB) {
		if tx.Statement.Table == "audit_events" {
			_ = tx.AddError(err())
		}
	}); regErr != nil {
		t.Fatal(regErr)
	}
}
