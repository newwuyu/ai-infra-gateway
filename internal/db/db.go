package db

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ai-infra-gateway/internal/config"
	"ai-infra-gateway/internal/crypto"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Open initializes the database (SQLite pure-Go or MySQL) and runs AutoMigrate.
func Open(cfg *config.Config) (*gorm.DB, error) {
	gormCfg := &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	}

	var gdb *gorm.DB
	var err error

	switch strings.ToLower(cfg.DBDriver) {
	case "sqlite":
		dsn := cfg.DBDSN
		if dsn != ":memory:" && !strings.HasPrefix(dsn, "file::memory:") {
			dir := filepath.Dir(dsn)
			if dir != "" && dir != "." {
				if mkErr := os.MkdirAll(dir, 0700); mkErr != nil {
					return nil, fmt.Errorf("create sqlite dir: %w", mkErr)
				}
			}
		}
		gdb, err = gorm.Open(sqlite.Open(dsn), gormCfg)
		if err != nil {
			return nil, fmt.Errorf("open sqlite: %w", err)
		}
		sqlDB, err := gdb.DB()
		if err != nil {
			return nil, fmt.Errorf("sqlite sql.DB: %w", err)
		}
		// Avoid SQLITE_BUSY under concurrent writes.
		sqlDB.SetMaxOpenConns(1)
		if _, err := sqlDB.Exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;"); err != nil {
			return nil, fmt.Errorf("sqlite pragma: %w", err)
		}

	case "mysql":
		gdb, err = gorm.Open(mysql.Open(cfg.DBDSN), gormCfg)
		if err != nil {
			return nil, fmt.Errorf("open mysql: %w", err)
		}
		sqlDB, err := gdb.DB()
		if err != nil {
			return nil, fmt.Errorf("mysql sql.DB: %w", err)
		}
		sqlDB.SetMaxOpenConns(20)
		sqlDB.SetMaxIdleConns(5)
		sqlDB.SetConnMaxLifetime(30 * time.Minute)

	default:
		return nil, fmt.Errorf("unsupported db driver: %s", cfg.DBDriver)
	}

	if err := gdb.AutoMigrate(
		&AdminUser{},
		&SSHHost{},
		&MySQLInstance{},
		&Agent{},
		&Policy{},
		&AccessHold{},
		&ApprovalRequest{},
		&AuditLog{},
		&SystemSetting{},
		&PendingMySQLCleanup{},
	); err != nil {
		return nil, fmt.Errorf("automigrate: %w", err)
	}

	return gdb, nil
}

// SeedDefaultAdmin creates the initial admin user if no users exist yet.
// Returns (created, username, generatedPasswordIfAny, err).
func SeedDefaultAdmin(gdb *gorm.DB, username, configuredPassword string) (bool, string, string, error) {
	var genPass string
	created, user, err := SeedDefaultAdminWithHook(gdb, username, configuredPassword, func(_, pass string) error {
		genPass = pass
		return nil
	})
	return created, user, genPass, err
}

// SeedDefaultAdminWithHook creates the initial admin user atomically inside a transaction.
// When a random password is generated, onGenerated is invoked BEFORE commit so failures
// (e.g. inability to write the 0600 password file) roll back the admin row cleanly.
func SeedDefaultAdminWithHook(gdb *gorm.DB, username, configuredPassword string, onGenerated func(user, pass string) error) (bool, string, error) {
	if strings.TrimSpace(username) == "" {
		username = "admin"
	}
	var created bool
	err := gdb.Transaction(func(tx *gorm.DB) error {
		var count int64
		if err := tx.Model(&AdminUser{}).Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			return nil
		}
		pw := configuredPassword
		generated := ""
		if pw == "" {
			var err error
			pw, err = crypto.RandomPassword(16)
			if err != nil {
				return err
			}
			generated = pw
		}
		hash, err := crypto.HashPassword(pw)
		if err != nil {
			return err
		}
		user := AdminUser{
			ID:           uuid.NewString(),
			Username:     username,
			PasswordHash: hash,
			Role:         "admin",
		}
		if err := tx.Create(&user).Error; err != nil {
			return err
		}
		if generated != "" && onGenerated != nil {
			if err := onGenerated(username, generated); err != nil {
				return err
			}
		}
		created = true
		return nil
	})
	if err != nil {
		return false, "", err
	}
	return created, username, nil
}
