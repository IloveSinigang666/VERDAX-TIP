// Package config loads environment-based configuration with sensible defaults.
package config

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

// Config holds all runtime configuration for the backend.
type Config struct {
	HTTPAddr string
	LogLevel slog.Level

	Postgres PostgresConfig
	Redis    RedisConfig

	// Data source credentials
	OTXAPIKey string
	NVDAPIKey string

	// TAXII server auth (empty = open, local-only)
	TAXIIAPIKey string

	// Sync behavior
	SyncOnStart bool
	Feeds       FeedIntervals

	// Outbound HTTP for connectors
	HTTPTimeout time.Duration
	UserAgent   string
}

type PostgresConfig struct {
	Host     string
	Port     string
	DB       string
	User     string
	Password string
	SSLMode  string
}

// DSN returns the pgx connection string.
func (p PostgresConfig) DSN() string {
	return fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=%s",
		p.User, p.Password, p.Host, p.Port, p.DB, p.SSLMode)
}

type RedisConfig struct {
	Addr     string
	Password string
	DB       int
}

// FeedIntervals holds per-feed sync intervals in minutes.
type FeedIntervals struct {
	Attack int
	NVD    int
	EPSS   int
	KEV    int
	OTX    int
}

// Load reads configuration from the environment, applying an optional .env file.
// It searches the working directory and, when run from backend/, the repo root.
func Load() (*Config, error) {
	// Load .env if present (values already in the environment take precedence).
	_ = godotenv.Load()
	_ = godotenv.Load("../.env")

	cfg := &Config{
		HTTPAddr:  getEnv("HTTP_ADDR", ":8080"),
		LogLevel:  parseLogLevel(getEnv("LOG_LEVEL", "info")),
		OTXAPIKey:   strings.TrimSpace(getEnv("OTX_API_KEY", "")),
		NVDAPIKey:   strings.TrimSpace(getEnv("NVD_API_KEY", "")),
		TAXIIAPIKey: strings.TrimSpace(getEnv("TAXII_API_KEY", "")),
		SyncOnStart: getEnvBool("SYNC_ON_START", true),
		Feeds: FeedIntervals{
			Attack: getEnvInt("ATTACK_INTERVAL_MINUTES", 7*24*60), // weekly
			NVD:    getEnvInt("NVD_INTERVAL_MINUTES", 60),
			EPSS:   getEnvInt("EPSS_INTERVAL_MINUTES", 24*60), // daily
			KEV:    getEnvInt("KEV_INTERVAL_MINUTES", 60),
			OTX:    getEnvInt("OTX_INTERVAL_MINUTES", 30),
		},
		HTTPTimeout: getEnvDuration("HTTP_TIMEOUT", 15*time.Minute),
		UserAgent:   getEnv("USER_AGENT", "tip-backend/0.1"),
		Postgres: PostgresConfig{
			Host:     getEnv("POSTGRES_HOST", "localhost"),
			Port:     getEnv("POSTGRES_PORT", "5432"),
			DB:       getEnv("POSTGRES_DB", "tip"),
			User:     getEnv("POSTGRES_USER", "tip"),
			Password: getEnv("POSTGRES_PASSWORD", "tip_dev_password"),
			SSLMode:  getEnv("POSTGRES_SSLMODE", "disable"),
		},
		Redis: RedisConfig{
			Addr:     getEnv("REDIS_ADDR", fmt.Sprintf("%s:%s", getEnv("REDIS_HOST", "localhost"), getEnv("REDIS_PORT", "6379"))),
			Password: getEnv("REDIS_PASSWORD", ""),
			DB:       getEnvInt("REDIS_DB", 0),
		},
	}

	return cfg, nil
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getEnvInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func getEnvBool(key string, def bool) bool {
	if v := os.Getenv(key); v != "" {
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return def
}

func getEnvDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func parseLogLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
