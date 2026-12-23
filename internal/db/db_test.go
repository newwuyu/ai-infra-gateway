package db

import (
	"errors"
	"testing"

	"ai-infra-gateway/internal/config"
)

func TestSeedDefaultAdminRollbackOnHookFailure(t *testing.T) {
	cfg := config.Default()
	cfg.DBDriver = "sqlite"
	cfg.DBDSN = ":memory:"
	gdb, err := Open(cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// #24: If password delivery hook fails, AdminUser creation MUST roll back so next boot recovers cleanly.
	_, _, err = SeedDefaultAdminWithHook(gdb, "admin", "", func(_, _ string) error {
		return errors.New("read-only filesystem")
	})
	if err == nil {
		t.Fatal("expected SeedDefaultAdminWithHook to fail when hook fails")
	}
	var count int64
	gdb.Model(&AdminUser{}).Count(&count)
	if count != 0 {
		t.Fatalf("expected 0 admin users after rolled-back seed, got %d", count)
	}

	created, user, err := SeedDefaultAdminWithHook(gdb, "admin", "RecoveredPass123!", nil)
	if err != nil || !created || user != "admin" {
		t.Fatalf("expected recovery seed to succeed, got created=%v user=%q err=%v", created, user, err)
	}
}
