// Package connectors defines the sync interface shared by all data sources
// and the HTTP client helpers they use.
package connectors

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"time"

	"tip/backend/internal/events"
	"tip/backend/internal/geoip"
	"tip/backend/internal/store"
)

// Feed IDs used in the feeds registry.
const (
	FeedKEV    = "kev"
	FeedEPSS   = "epss"
	FeedATTACK = "attack"
	FeedNVD    = "nvd"
	FeedOTX    = "otx"
)

// Connector is one data source that can synchronize intelligence into the store.
type Connector interface {
	// ID matches the feeds registry row.
	ID() string
	// Run performs one sync using the provided context. Incremental
	// connectors read rc.Cursor and return the advanced cursor in Result.
	Run(ctx context.Context, rc *RunContext) (Result, error)
}

// RunContext carries everything a connector run needs.
type RunContext struct {
	Store     *store.Store
	HTTP      *http.Client
	Log       *slog.Logger
	Events    *events.Hub
	UserAgent string
	// GeoIP resolves IP indicators to country codes; nil when unavailable.
	GeoIP *geoip.Resolver
	// Cursor is the persisted cursor from the previous run (never nil).
	Cursor map[string]any
	// Config is the feed's configuration object (never nil).
	Config map[string]any
}

// Result reports what one run did plus the new cursor.
type Result struct {
	Stats  map[string]any
	Cursor map[string]any
}

// BumpInt increments an integer stat counter, creating it if missing.
// Stats maps hold `any` values for JSON friendliness; this avoids nil
// type-assertion panics when a counter was not pre-initialized.
func BumpInt(stats map[string]any, key string, n int) {
	cur, _ := stats[key].(int)
	stats[key] = cur + n
}

// CfgString reads a string config value with a default.
func (rc *RunContext) CfgString(key, def string) string {
	if v, ok := rc.Config[key].(string); ok && v != "" {
		return v
	}
	return def
}

// CfgFloat reads a numeric config value with a default.
func (rc *RunContext) CfgFloat(key string, def float64) float64 {
	if v, ok := rc.Config[key].(float64); ok && v > 0 {
		return v
	}
	return def
}

// CfgInt reads an integer config value with a default.
func (rc *RunContext) CfgInt(key string, def int) int {
	if v, ok := rc.Config[key].(float64); ok && v > 0 {
		return int(v)
	}
	return def
}

// ---------------------------------------------------------------------------
// HTTP helpers with retry/backoff for rate limits and transient errors
// ---------------------------------------------------------------------------

// DoGet performs a GET request with retries on 429/5xx and network errors.
func (rc *RunContext) DoGet(ctx context.Context, url string, headers map[string]string) (*http.Response, []byte, error) {
	const maxAttempts = 4
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("connectors: build request: %w", err)
		}
		req.Header.Set("User-Agent", rc.UserAgent)
		req.Header.Set("Accept", "*/*")
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := rc.HTTP.Do(req)
		if err != nil {
			lastErr = err
		} else {
			switch {
			case resp.StatusCode >= 200 && resp.StatusCode < 300:
				body, err := io.ReadAll(io.LimitReader(resp.Body, 512<<20)) // 512MB cap
				_ = resp.Body.Close()
				if err != nil {
					lastErr = fmt.Errorf("read body: %w", err)
				} else {
					return resp, body, nil
				}
			case resp.StatusCode == http.StatusTooManyRequests,
				resp.StatusCode >= 500:
				retry := retryAfter(resp)
				_ = resp.Body.Close()
				lastErr = fmt.Errorf("http %d from %s", resp.StatusCode, hostOf(url))
				rc.Log.Warn("connectors: retrying", "url", redactURL(url), "status", resp.StatusCode, "wait", retry.String(), "attempt", attempt)
				select {
				case <-ctx.Done():
					return nil, nil, ctx.Err()
				case <-time.After(retry):
				}
			default:
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
				_ = resp.Body.Close()
				return resp, nil, fmt.Errorf("connectors: http %d from %s: %s", resp.StatusCode, hostOf(url), truncate(string(body), 300))
			}
		}

		if attempt < maxAttempts {
			wait := backoff(attempt)
			rc.Log.Warn("connectors: retrying", "url", redactURL(url), "err", lastErr, "wait", wait.String(), "attempt", attempt)
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	return nil, nil, fmt.Errorf("connectors: %s failed after %d attempts: %w", hostOf(url), maxAttempts, lastErr)
}

func backoff(attempt int) time.Duration {
	d := time.Duration(math.Pow(2, float64(attempt))) * time.Second
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

func retryAfter(resp *http.Response) time.Duration {
	if v := resp.Header.Get("Retry-After"); v != "" {
		var secs int
		if _, err := fmt.Sscanf(v, "%d", &secs); err == nil && secs > 0 && secs <= 300 {
			return time.Duration(secs) * time.Second
		}
	}
	return 10 * time.Second
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return u.Host
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// redactURL strips query strings that may carry API keys before logging.
func redactURL(url string) string {
	for i := 0; i < len(url); i++ {
		if url[i] == '?' {
			return url[:i] + "?..."
		}
	}
	return url
}
