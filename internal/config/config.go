package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Port               int    `yaml:"port"`
	DBDriver           string `yaml:"db_driver"`
	DBDSN              string `yaml:"db_dsn"`
	MasterKey          string `yaml:"master_key"`
	MasterKeyFile      string `yaml:"master_key_file"`
	JWTSecret          string   `yaml:"jwt_secret"`
	JWTTTLHours        int      `yaml:"jwt_ttl_hours"`
	TrustedProxies     []string `yaml:"trusted_proxies"`
	AdminUsername      string   `yaml:"admin_username"`
	AdminPassword      string `yaml:"admin_password"`
	ApprovalTTLMinutes int    `yaml:"approval_ttl_minutes"`
	DataDir            string `yaml:"data_dir"`
}

func Default() *Config {
	return &Config{
		Port:               8080,
		DBDriver:           "sqlite",
		DBDSN:              "./data/gateway.db",
		MasterKeyFile:      "./data/master.key",
		JWTTTLHours:        8,
		TrustedProxies:     []string{"127.0.0.1", "::1"},
		AdminUsername:      "admin",
		ApprovalTTLMinutes: 5,
		DataDir:            "./data",
	}
}

func Load(yamlPath string) (*Config, error) {
	cfg := Default()

	if yamlPath != "" {
		raw, err := os.ReadFile(yamlPath)
		if err != nil {
			if !os.IsNotExist(err) {
				return nil, fmt.Errorf("read config file: %w", err)
			}
		} else {
			if err := yaml.Unmarshal(raw, cfg); err != nil {
				return nil, fmt.Errorf("parse config yaml: %w", err)
			}
		}
	}

	if v := os.Getenv("PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid PORT: %q", v)
		}
		cfg.Port = p
	}
	if v := strings.TrimSpace(os.Getenv("DB_DRIVER")); v != "" {
		cfg.DBDriver = strings.ToLower(v)
	}
	if v := os.Getenv("DB_DSN"); v != "" {
		cfg.DBDSN = v
	}
	if v := os.Getenv("GATEWAY_MASTER_KEY"); v != "" {
		cfg.MasterKey = v
	}
	if v := os.Getenv("GATEWAY_MASTER_KEY_FILE"); v != "" {
		cfg.MasterKeyFile = v
	}
	if v := os.Getenv("JWT_SECRET"); v != "" {
		cfg.JWTSecret = v
	}
	if v := os.Getenv("JWT_TTL_HOURS"); v != "" {
		h, err := strconv.Atoi(v)
		if err != nil || h <= 0 {
			return nil, fmt.Errorf("invalid JWT_TTL_HOURS: %q", v)
		}
		cfg.JWTTTLHours = h
	}
	if v := os.Getenv("TRUSTED_PROXIES"); v != "" {
		parts := strings.Split(v, ",")
		proxies := make([]string, 0, len(parts))
		for _, p := range parts {
			if tp := strings.TrimSpace(p); tp != "" {
				proxies = append(proxies, tp)
			}
		}
		cfg.TrustedProxies = proxies
	}
	if v := os.Getenv("ADMIN_USERNAME"); v != "" {
		cfg.AdminUsername = v
	}
	if v := os.Getenv("ADMIN_PASSWORD"); v != "" {
		cfg.AdminPassword = v
	}
	if v := os.Getenv("APPROVAL_TTL_MINUTES"); v != "" {
		m, err := strconv.Atoi(v)
		if err != nil || m <= 0 {
			return nil, fmt.Errorf("invalid APPROVAL_TTL_MINUTES: %q", v)
		}
		cfg.ApprovalTTLMinutes = m
	}
	if v := os.Getenv("DATA_DIR"); v != "" {
		cfg.DataDir = v
	}

	if cfg.DBDriver != "sqlite" && cfg.DBDriver != "mysql" {
		return nil, fmt.Errorf("unsupported DB_DRIVER %q: must be sqlite or mysql", cfg.DBDriver)
	}
	if cfg.ApprovalTTLMinutes <= 0 {
		cfg.ApprovalTTLMinutes = 5
	}
	if cfg.JWTTTLHours <= 0 {
		cfg.JWTTTLHours = 8
	}

	return cfg, nil
}
