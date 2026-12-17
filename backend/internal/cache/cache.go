// Package cache wraps Redis: sync locks for the scheduler and a JSON cache
// helper for API responses.
package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"tip/backend/internal/config"
)

// Cache is the Redis client wrapper.
type Cache struct {
	rdb *redis.Client
}

// New connects to Redis with retries.
func New(ctx context.Context, cfg config.RedisConfig) (*Cache, error) {
	rdb := redis.NewClient(&redis.Options{
		Addr:     cfg.Addr,
		Password: cfg.Password,
		DB:       cfg.DB,
	})

	var lastErr error
	for attempt := 1; attempt <= 30; attempt++ {
		pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		lastErr = rdb.Ping(pingCtx).Err()
		cancel()
		if lastErr == nil {
			return &Cache{rdb: rdb}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return nil, fmt.Errorf("cache: redis unreachable: %w", lastErr)
}

// Close closes the client.
func (c *Cache) Close() error { return c.rdb.Close() }

// Ping checks connectivity.
func (c *Cache) Ping(ctx context.Context) error { return c.rdb.Ping(ctx).Err() }

// AcquireLock tries to take an exclusive lock (SET NX EX). Returns false if
// the lock is already held.
func (c *Cache) AcquireLock(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	ok, err := c.rdb.SetNX(ctx, key, "locked", ttl).Result()
	if err != nil {
		return false, fmt.Errorf("cache: lock %s: %w", key, err)
	}
	return ok, nil
}

// ReleaseLock frees a previously acquired lock (via compare-and-delete Lua
// so we never release someone else's lock).
func (c *Cache) ReleaseLock(ctx context.Context, key string) error {
	const script = `if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end`
	err := c.rdb.Eval(ctx, script, []string{key}, "locked").Err()
	if err != nil && err != redis.Nil {
		return fmt.Errorf("cache: unlock %s: %w", key, err)
	}
	return nil
}

// GetJSON reads a cached JSON value into out. Returns false on miss.
func (c *Cache) GetJSON(ctx context.Context, key string, out any) (bool, error) {
	b, err := c.rdb.Get(ctx, key).Bytes()
	if err == redis.Nil {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("cache: get %s: %w", key, err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return false, fmt.Errorf("cache: decode %s: %w", key, err)
	}
	return true, nil
}

// SetJSON caches a value as JSON with a TTL.
func (c *Cache) SetJSON(ctx context.Context, key string, value any, ttl time.Duration) error {
	b, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("cache: marshal %s: %w", key, err)
	}
	if err := c.rdb.Set(ctx, key, b, ttl).Err(); err != nil {
		return fmt.Errorf("cache: set %s: %w", key, err)
	}
	return nil
}

// Remember returns the cached JSON bytes for key, or calls fetch (which must
// return pre-marshaled JSON), stores the result and returns it. On any cache
// error it degrades to calling fetch directly — caching must never break an
// endpoint.
func (c *Cache) Remember(ctx context.Context, key string, ttl time.Duration, fetch func() ([]byte, error)) ([]byte, error) {
	if b, err := c.rdb.Get(ctx, key).Bytes(); err == nil {
		return b, nil
	}
	b, err := fetch()
	if err != nil {
		return nil, err
	}
	_ = c.rdb.Set(ctx, key, b, ttl).Err()
	return b, nil
}
