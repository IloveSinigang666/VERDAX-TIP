// Package scheduler runs every enabled connector on its configured interval
// with a Redis mutual-exclusion lock, resumable cursors and run history.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"tip/backend/internal/cache"
	"tip/backend/internal/config"
	"tip/backend/internal/connectors"
	"tip/backend/internal/events"
	"tip/backend/internal/geoip"
	"tip/backend/internal/store"
)

// Scheduler manages connector workers.
type Scheduler struct {
	store  *store.Store
	cache  *cache.Cache
	hub    *events.Hub
	log    *slog.Logger
	cfg    *config.Config
	client *http.Client
	geoip  *geoip.Resolver

	connectors map[string]connectors.Connector
	triggers   map[string]chan string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New builds a scheduler from the connector registry.
func New(st *store.Store, c *cache.Cache, hub *events.Hub, cfg *config.Config, log *slog.Logger,
	conns ...connectors.Connector) *Scheduler {
	reg := make(map[string]connectors.Connector, len(conns))
	triggers := make(map[string]chan string, len(conns))
	for _, conn := range conns {
		reg[conn.ID()] = conn
		triggers[conn.ID()] = make(chan string, 1)
	}
	return &Scheduler{
		store:      st,
		cache:      c,
		hub:        hub,
		log:        log,
		cfg:        cfg,
		client:     &http.Client{Timeout: cfg.HTTPTimeout},
		connectors: reg,
		triggers:   triggers,
	}
}

// SeedFeeds registers all connectors in the feeds table (metadata only).
// Feeds whose credentials are missing are created disabled.
func (s *Scheduler) SeedFeeds(ctx context.Context) error {
	otxEnabled := s.cfg.OTXAPIKey != ""
	defs := []store.Feed{
		{ID: connectors.FeedKEV, Name: "CISA Known Exploited Vulnerabilities",
			Description: "Official catalog of vulnerabilities known to be actively exploited (JSON catalog).",
			Enabled:     true, IntervalMinutes: s.cfg.Feeds.KEV,
			Config: map[string]any{}},
		{ID: connectors.FeedEPSS, Name: "FIRST EPSS Scores",
			Description: "Daily Exploit Prediction Scoring System scores for all CVEs (CSV export).",
			Enabled:     true, IntervalMinutes: s.cfg.Feeds.EPSS,
			Config: map[string]any{}},
		{ID: connectors.FeedATTACK, Name: "MITRE ATT&CK",
			Description: "Enterprise, ICS and Mobile STIX 2.1 bundles from attack-stix-data.",
			Enabled:     true, IntervalMinutes: s.cfg.Feeds.Attack,
			Config: map[string]any{}},
		{ID: connectors.FeedNVD, Name: "NIST NVD",
			Description: "CVEs with CVSS, CWE and references from the NVD CVE API 2.0. First run performs a full backfill.",
			Enabled:     true, IntervalMinutes: s.cfg.Feeds.NVD,
			Config: map[string]any{}},
		{ID: connectors.FeedOTX, Name: "AlienVault OTX",
			Description: "Subscribed pulses normalized to STIX 2.1 (indicators, threat actors, malware, ATT&CK links)." + otxNote(s.cfg.OTXAPIKey == ""),
			Enabled:     otxEnabled, IntervalMinutes: s.cfg.Feeds.OTX,
			Config: otxSeedConfig(s.cfg.OTXAPIKey == "")},
	}
	for _, f := range defs {
		if err := s.store.UpsertFeedSeed(ctx, f); err != nil {
			return err
		}
	}
	s.log.Info("scheduler: feeds seeded", "count", len(defs))
	return nil
}

func otxNote(missing bool) string {
	if missing {
		return " Disabled: set OTX_API_KEY to enable."
	}
	return ""
}

// otxSeedConfig marks the feed as credential-gated while the key is missing,
// so seeding keeps it disabled and auto-enables it once the key appears.
func otxSeedConfig(missing bool) map[string]any {
	if missing {
		return map[string]any{"requires_key": true}
	}
	return map[string]any{}
}

// Start seeds feeds and launches one worker per connector. Feeds optionally
// sync immediately at startup, staggered to avoid hammering sources.
func (s *Scheduler) Start(parent context.Context) {
	s.ctx, s.cancel = context.WithCancel(parent)

	if err := s.SeedFeeds(s.ctx); err != nil {
		s.log.Error("scheduler: seeding feeds failed", "err", err)
	}
	if err := s.store.AbortStaleRuns(s.ctx); err != nil {
		s.log.Warn("scheduler: could not abort stale runs", "err", err)
	}

	// GeoIP: best-effort setup — the platform works without it.
	geoPath, err := geoip.EnsureDB(s.ctx, "data", s.client, s.log)
	if err != nil {
		s.log.Warn("scheduler: geoIP unavailable, attack-origin attribution disabled", "err", err)
	} else {
		if resolver, err := geoip.Open(geoPath); err != nil {
			s.log.Warn("scheduler: geoIP open failed", "err", err)
		} else {
			s.geoip = resolver
			s.log.Info("scheduler: geoIP ready", "db", geoPath)
		}
	}

	// Clear sync locks left over from a previous process: after a restart no
	// other instance legitimately holds them, and a stale lock would silently
	// block feeds for up to the lock TTL.
	for id := range s.connectors {
		if err := s.cache.ReleaseLock(s.ctx, "tip:lock:feed:"+id); err != nil {
			s.log.Warn("scheduler: could not clear stale lock", "feed", id, "err", err)
		}
	}

	for id := range s.connectors {
		s.wg.Add(1)
		go s.worker(id)
		if s.cfg.SyncOnStart {
			go func(feedID string) {
				time.Sleep(2 * time.Second) // stagger
				select {
				case s.triggers[feedID] <- "startup":
				default:
				}
			}(id)
		}
	}
	s.log.Info("scheduler: started", "feeds", len(s.connectors), "sync_on_start", s.cfg.SyncOnStart)
}

// Stop cancels workers and waits for in-flight runs to wind down.
func (s *Scheduler) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
	s.log.Info("scheduler: stopped")
}

// TriggerNow queues an immediate run for a feed.
func (s *Scheduler) TriggerNow(feedID string) error {
	if _, ok := s.connectors[feedID]; !ok {
		return fmt.Errorf("unknown feed %q", feedID)
	}
	select {
	case s.triggers[feedID] <- "manual":
		return nil
	default:
		return errors.New("sync already queued for this feed")
	}
}

// worker loops for one feed, re-reading the interval after every run so
// configuration changes take effect without a restart.
func (s *Scheduler) worker(feedID string) {
	defer s.wg.Done()
	for {
		rt, err := s.store.GetFeedRuntime(s.ctx, feedID)
		if err != nil {
			s.log.Error("scheduler: feed runtime unavailable", "feed", feedID, "err", err)
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
			continue
		}
		interval := rt.Interval
		if interval < time.Minute {
			interval = time.Minute
		}
		ticker := time.NewTicker(interval)

		select {
		case <-s.ctx.Done():
			ticker.Stop()
			return
		case <-ticker.C:
			ticker.Stop()
			if !s.runFeed(feedID, "schedule") {
				// Skipped due to a held lock: retry soon rather than
				// waiting a full interval (which can be a day).
				select {
				case <-s.ctx.Done():
					return
				case <-time.After(2 * time.Minute):
				}
			}
		case trigger := <-s.triggers[feedID]:
			ticker.Stop()
			s.runFeed(feedID, trigger)
		}
	}
}

// runFeed performs one guarded connector run with full run bookkeeping.
// Returns false when the run was skipped because another run holds the lock.
func (s *Scheduler) runFeed(feedID, trigger string) bool {
	ctx := s.ctx
	rt, err := s.store.GetFeedRuntime(ctx, feedID)
	if err != nil {
		s.log.Error("scheduler: cannot load feed", "feed", feedID, "err", err)
		return true
	}
	if !rt.Enabled {
		return true
	}

	// Redis lock prevents overlapping runs (e.g. manual + scheduled).
	// TTL is clamped: long enough for the slowest run (NVD backfill),
	// short enough that a crashed process does not block the next run all day.
	lockKey := "tip:lock:feed:" + feedID
	ttl := rt.Interval * 2
	if ttl < 10*time.Minute {
		ttl = 10 * time.Minute
	}
	if ttl > 60*time.Minute {
		ttl = 60 * time.Minute
	}
	acquired, err := s.cache.AcquireLock(ctx, lockKey, ttl)
	if err != nil {
		s.log.Warn("scheduler: lock check failed", "feed", feedID, "err", err)
		return true
	}
	if !acquired {
		s.log.Info("scheduler: run skipped, another run holds the lock", "feed", feedID)
		return false
	}
	defer func() { _ = s.cache.ReleaseLock(context.Background(), lockKey) }()

	runID, err := s.store.StartRun(ctx, feedID, trigger)
	if err != nil {
		s.log.Error("scheduler: cannot record run", "feed", feedID, "err", err)
		return true
	}

	conn := s.connectors[feedID]
	cursor := rt.Cursor
	if cursor == nil {
		cursor = map[string]any{}
	}
	cfg := rt.Config
	if cfg == nil {
		cfg = map[string]any{}
	}
	rc := &connectors.RunContext{
		Store:     s.store,
		HTTP:      s.client,
		Log:       s.log.With("feed", feedID, "run", runID),
		Events:    s.hub,
		UserAgent: s.cfg.UserAgent,
		GeoIP:     s.geoip,
		Cursor:    cursor,
		Config:    cfg,
	}

	start := time.Now()
	s.hub.PublishData("sync.started", map[string]any{"feed": feedID, "trigger": trigger, "run_id": runID})
	s.log.Info("scheduler: run started", "feed", feedID, "trigger", trigger)

	// A panicking connector must never take down the whole server.
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("scheduler: connector panicked", "feed", feedID, "panic", r,
				"stack", string(debug.Stack()))
			_ = s.store.FinishRun(ctx, runID, "failed", map[string]any{}, fmt.Sprintf("panic: %v", r))
			s.hub.PublishData("sync.failed", map[string]any{"feed": feedID, "run_id": runID, "error": fmt.Sprintf("panic: %v", r)})
		}
	}()

	result, err := conn.Run(ctx, rc)

	elapsed := time.Since(start)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			s.log.Warn("scheduler: run canceled", "feed", feedID)
			stats := result.Stats
			if stats == nil {
				stats = map[string]any{}
			}
			stats["canceled"] = true
			_ = s.store.FinishRun(ctx, runID, "failed", stats, "canceled")
			s.hub.PublishData("sync.canceled", map[string]any{"feed": feedID, "run_id": runID})
			return true
		}
		s.log.Error("scheduler: run failed", "feed", feedID, "elapsed", elapsed.Round(time.Second).String(), "err", err)
		stats := result.Stats
		if stats == nil {
			stats = map[string]any{}
		}
		_ = s.store.FinishRun(ctx, runID, "failed", stats, err.Error())
		s.hub.PublishData("sync.failed", map[string]any{"feed": feedID, "run_id": runID, "error": err.Error()})
		return true
	}

	if result.Cursor != nil {
		if err := s.store.SaveFeedCursor(ctx, feedID, result.Cursor); err != nil {
			s.log.Error("scheduler: saving cursor failed", "feed", feedID, "err", err)
		}
	}
	stats := result.Stats
	if stats == nil {
		stats = map[string]any{}
	}
	stats["elapsed_seconds"] = elapsed.Seconds()
	_ = s.store.FinishRun(ctx, runID, "success", stats, "")
	s.hub.PublishData("sync.finished", map[string]any{"feed": feedID, "run_id": runID, "stats": stats})
	s.log.Info("scheduler: run finished", "feed", feedID, "elapsed", elapsed.Round(time.Second).String())
	return true
}
