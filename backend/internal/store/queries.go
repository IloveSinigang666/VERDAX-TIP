package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tip/backend/internal/geoip"
)

// ---------------------------------------------------------------------------
// Indicators
// ---------------------------------------------------------------------------

// IndicatorRow is a listed indicator with its essential fields.
type IndicatorRow struct {
	StixID       string     `json:"stix_id"`
	IOCType      string     `json:"ioc_type"`
	Value        string     `json:"value"`
	Pattern      string     `json:"pattern,omitempty"`
	Name         string     `json:"name,omitempty"`
	Description  string     `json:"description,omitempty"`
	IndicatorTypes []string `json:"indicator_types"`
	Labels       []string   `json:"labels"`
	TLP          string     `json:"tlp"`
	Confidence   int        `json:"confidence"`
	ValidFrom    *time.Time `json:"valid_from,omitempty"`
	SourceFeed   string     `json:"source_feed"`
	Modified     time.Time  `json:"modified"`
}

// IndicatorFilter narrows indicator listings.
type IndicatorFilter struct {
	Types   []string
	Sources []string
	TLP     []string
	Country string
	Q       string
	Limit   int
	Offset  int
}

// ListIndicators returns a page of indicators and the total count.
func (s *Store) ListIndicators(ctx context.Context, f IndicatorFilter) ([]IndicatorRow, int64, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}

	where := []string{"true"}
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	if len(f.Types) > 0 {
		where = append(where, "ioc_type = ANY("+arg(f.Types)+")")
	}
	if len(f.Sources) > 0 {
		where = append(where, "source_feed = ANY("+arg(f.Sources)+")")
	}
	if len(f.TLP) > 0 {
		where = append(where, "tlp = ANY("+arg(f.TLP)+")")
	}
	if f.Country != "" {
		where = append(where, "country_code = "+arg(strings.ToUpper(f.Country)))
	}
	if f.Q != "" {
		p := "%" + f.Q + "%"
		where = append(where, "(value ILIKE "+arg(p)+" OR name ILIKE "+arg(p)+")")
	}

	base := `FROM indicators WHERE ` + strings.Join(where, " AND ")

	var total int64
	if err := s.pool.QueryRow(ctx, "SELECT count(*) "+base, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count indicators: %w", err)
	}

	sql := `SELECT stix_id, ioc_type, value, COALESCE(pattern,''), COALESCE(name,''),
		COALESCE(description,''), indicator_types, labels, tlp, COALESCE(confidence,0),
		valid_from, source_feed, modified
		` + base + fmt.Sprintf(" ORDER BY modified DESC LIMIT %d OFFSET %d", f.Limit, f.Offset)

	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list indicators: %w", err)
	}
	defer rows.Close()

	items, err := scanIndicatorRows(rows)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func scanIndicatorRows(rows pgx.Rows) ([]IndicatorRow, error) {
	defer rows.Close()
	var out []IndicatorRow
	for rows.Next() {
		var r IndicatorRow
		if err := rows.Scan(&r.StixID, &r.IOCType, &r.Value, &r.Pattern, &r.Name,
			&r.Description, &r.IndicatorTypes, &r.Labels, &r.TLP, &r.Confidence,
			&r.ValidFrom, &r.SourceFeed, &r.Modified); err != nil {
			return nil, fmt.Errorf("store: scan indicator: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetIndicator returns a single indicator row plus its full STIX object.
func (s *Store) GetIndicator(ctx context.Context, stixID string) (*IndicatorRow, map[string]any, error) {
	row := s.pool.QueryRow(ctx, `SELECT stix_id, ioc_type, value, COALESCE(pattern,''),
		COALESCE(name,''), COALESCE(description,''), indicator_types, labels, tlp,
		COALESCE(confidence,0), valid_from, source_feed, modified
		FROM indicators WHERE stix_id = $1`, stixID)

	var r IndicatorRow
	if err := row.Scan(&r.StixID, &r.IOCType, &r.Value, &r.Pattern, &r.Name,
		&r.Description, &r.IndicatorTypes, &r.Labels, &r.TLP, &r.Confidence,
		&r.ValidFrom, &r.SourceFeed, &r.Modified); err != nil {
		return nil, nil, fmt.Errorf("store: get indicator: %w", err)
	}

	obj, err := s.GetStixObject(ctx, stixID)
	if err != nil {
		return nil, nil, err
	}
	return &r, obj, nil
}

// GetStixObject returns the raw stored STIX object as a generic map.
func (s *Store) GetStixObject(ctx context.Context, id string) (map[string]any, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT data FROM stix_objects WHERE id = $1`, id).Scan(&raw)
	if err != nil {
		return nil, fmt.Errorf("store: get stix object: %w", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("store: decode stix object: %w", err)
	}
	return obj, nil
}

// ---------------------------------------------------------------------------
// Vulnerabilities
// ---------------------------------------------------------------------------

// VulnerabilityRow is a listed vulnerability with enrichment fields.
type VulnerabilityRow struct {
	CVEID          string     `json:"cve_id"`
	Description    string     `json:"description,omitempty"`
	Published      *time.Time `json:"published,omitempty"`
	LastModified   *time.Time `json:"last_modified,omitempty"`
	CVSSScore      *float64   `json:"cvss_score,omitempty"`
	CVSSVector     string     `json:"cvss_vector,omitempty"`
	CVSSVersion    string     `json:"cvss_version,omitempty"`
	Severity       string     `json:"severity,omitempty"`
	CWEs           []string   `json:"cwes"`
	EPSSScore      *float64   `json:"epss_score,omitempty"`
	EPSSPercentile *float64   `json:"epss_percentile,omitempty"`
	EPSSUpdatedAt  *time.Time `json:"epss_updated_at,omitempty"`
	KEV            bool       `json:"kev"`
	KEVDateAdded   *time.Time `json:"kev_date_added,omitempty"`
	KEVRansomware  bool       `json:"kev_ransomware"`
}

// VulnerabilityFilter narrows vulnerability listings.
type VulnerabilityFilter struct {
	KEV      *bool
	Severity string
	Q        string
	Sort     string // epss | cvss | published | modified
	Limit    int
	Offset   int
}

// ListVulnerabilities returns a page of vulnerabilities and the total count.
func (s *Store) ListVulnerabilities(ctx context.Context, f VulnerabilityFilter) ([]VulnerabilityRow, int64, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}

	where := []string{"true"}
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	if f.KEV != nil {
		where = append(where, "kev = "+arg(*f.KEV))
	}
	if f.Severity != "" {
		where = append(where, "severity = "+arg(strings.ToUpper(f.Severity)))
	}
	if f.Q != "" {
		p := "%" + f.Q + "%"
		where = append(where, "(cve_id ILIKE "+arg(p)+" OR description ILIKE "+arg(p)+")")
	}

	order := "published DESC NULLS LAST"
	switch f.Sort {
	case "epss":
		order = "epss_score DESC NULLS LAST, published DESC NULLS LAST"
	case "cvss":
		order = "cvss_score DESC NULLS LAST, published DESC NULLS LAST"
	case "modified":
		order = "last_modified DESC NULLS LAST"
	case "kev_date":
		order = "kev_date_added DESC NULLS LAST"
	}

	base := `FROM vulnerabilities WHERE ` + strings.Join(where, " AND ")

	var total int64
	if err := s.pool.QueryRow(ctx, "SELECT count(*) "+base, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count vulnerabilities: %w", err)
	}

	sql := `SELECT cve_id, COALESCE(description,''), published, last_modified,
		cvss_score, COALESCE(cvss_vector,''), COALESCE(cvss_version,''), COALESCE(severity,''),
		cwes, epss_score, epss_percentile, epss_updated_at,
		kev, kev_date_added, kev_ransomware
		` + base + fmt.Sprintf(" ORDER BY %s LIMIT %d OFFSET %d", order, f.Limit, f.Offset)

	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list vulnerabilities: %w", err)
	}
	defer rows.Close()

	var out []VulnerabilityRow
	for rows.Next() {
		var v VulnerabilityRow
		if err := rows.Scan(&v.CVEID, &v.Description, &v.Published, &v.LastModified,
			&v.CVSSScore, &v.CVSSVector, &v.CVSSVersion, &v.Severity, &v.CWEs,
			&v.EPSSScore, &v.EPSSPercentile, &v.EPSSUpdatedAt,
			&v.KEV, &v.KEVDateAdded, &v.KEVRansomware); err != nil {
			return nil, 0, fmt.Errorf("store: scan vulnerability: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// GetVulnerability returns one vulnerability with enrichment and references.
func (s *Store) GetVulnerability(ctx context.Context, cveID string) (map[string]any, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT to_jsonb(v) FROM (
		SELECT cve_id, description, published, last_modified, status,
		       cvss_score, cvss_vector, cvss_version, severity, cwes, refs,
		       epss_score, epss_percentile, epss_updated_at,
		       kev, kev_date_added, kev_due_date, kev_ransomware, kev_data
		FROM vulnerabilities WHERE cve_id = $1
	) v`, cveID).Scan(&raw)
	if err != nil {
		return nil, fmt.Errorf("store: get vulnerability: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Feeds
// ---------------------------------------------------------------------------

// Feed is one configured data source.
type Feed struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Description     string         `json:"description"`
	Enabled         bool           `json:"enabled"`
	IntervalMinutes int            `json:"interval_minutes"`
	Config          map[string]any `json:"config"`
	Cursor          map[string]any `json:"cursor"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

// FeedRun is one sync execution record.
type FeedRun struct {
	ID         int64          `json:"id"`
	FeedID     string         `json:"feed_id"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
	Status     string         `json:"status"`
	Trigger    string         `json:"trigger"`
	Stats      map[string]any `json:"stats"`
	Error      string         `json:"error,omitempty"`
}

// FeedStatus is a feed plus its most recent run.
type FeedStatus struct {
	Feed
	LastRun *FeedRun `json:"last_run"`
}

// UpsertFeedSeed inserts or refreshes feed registry metadata. User-toggled
// fields (interval, cursor) are preserved on conflict. Enabled is managed by
// the credential marker: a feed seeded with config.requires_key=true is kept
// disabled, and is auto-enabled once the key becomes available.
func (s *Store) UpsertFeedSeed(ctx context.Context, f Feed) error {
	cfg, _ := json.Marshal(f.Config)
	_, err := s.pool.Exec(ctx, `
		INSERT INTO feeds (id, name, description, enabled, interval_minutes, config)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			description = EXCLUDED.description,
			config = EXCLUDED.config,
			enabled = CASE
				WHEN feeds.config->>'requires_key' = 'true'
				     AND COALESCE(EXCLUDED.config->>'requires_key', '') = '' THEN true
				WHEN COALESCE(EXCLUDED.config->>'requires_key', '') = 'true' THEN false
				ELSE feeds.enabled
			END`,
		f.ID, f.Name, f.Description, f.Enabled, f.IntervalMinutes, cfg)
	if err != nil {
		return fmt.Errorf("store: seed feed %s: %w", f.ID, err)
	}
	return nil
}

// ListFeedStatuses returns all feeds with their latest run.
func (s *Store) ListFeedStatuses(ctx context.Context) ([]FeedStatus, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT f.id, f.name, f.description, f.enabled, f.interval_minutes,
		       f.config, f.cursor, f.updated_at,
		       r.id, r.started_at, r.finished_at, COALESCE(r.status,''), COALESCE(r.trigger,''), r.stats, COALESCE(r.error,'')
		FROM feeds f
		LEFT JOIN LATERAL (
			SELECT * FROM feed_runs fr WHERE fr.feed_id = f.id
			ORDER BY fr.started_at DESC LIMIT 1
		) r ON true
		ORDER BY f.id`)
	if err != nil {
		return nil, fmt.Errorf("store: list feeds: %w", err)
	}
	defer rows.Close()

	var out []FeedStatus
	for rows.Next() {
		var fs FeedStatus
		var cfg, cursor, stats []byte
		var runID *int64
		var startedAt, finishedAt *time.Time
		var status, trigger, runErr string

		if err := rows.Scan(&fs.ID, &fs.Name, &fs.Description, &fs.Enabled,
			&fs.IntervalMinutes, &cfg, &cursor, &fs.UpdatedAt,
			&runID, &startedAt, &finishedAt, &status, &trigger, &stats, &runErr); err != nil {
			return nil, fmt.Errorf("store: scan feed: %w", err)
		}
		_ = json.Unmarshal(cfg, &fs.Config)
		_ = json.Unmarshal(cursor, &fs.Cursor)
		if runID != nil {
			fr := &FeedRun{
				ID:         *runID,
				FeedID:     fs.ID,
				StartedAt:  *startedAt,
				FinishedAt: finishedAt,
				Status:     status,
				Trigger:    trigger,
				Error:      runErr,
			}
			_ = json.Unmarshal(stats, &fr.Stats)
			fs.LastRun = fr
		}
		out = append(out, fs)
	}
	return out, rows.Err()
}

// GetFeed returns one feed.
func (s *Store) GetFeed(ctx context.Context, id string) (*Feed, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, name, description, enabled, interval_minutes, config, cursor, updated_at
		FROM feeds WHERE id = $1`, id)
	var f Feed
	var cfg, cursor []byte
	if err := row.Scan(&f.ID, &f.Name, &f.Description, &f.Enabled, &f.IntervalMinutes,
		&cfg, &cursor, &f.UpdatedAt); err != nil {
		return nil, fmt.Errorf("store: get feed: %w", err)
	}
	_ = json.Unmarshal(cfg, &f.Config)
	_ = json.Unmarshal(cursor, &f.Cursor)
	return &f, nil
}

// FeedRuntime is the per-run snapshot the scheduler needs.
type FeedRuntime struct {
	Enabled  bool
	Interval time.Duration
	Config   map[string]any
	Cursor   map[string]any
}

// GetFeedRuntime returns enabled/interval/config/cursor for a feed.
func (s *Store) GetFeedRuntime(ctx context.Context, id string) (*FeedRuntime, error) {
	row := s.pool.QueryRow(ctx, `SELECT enabled, interval_minutes, config, cursor FROM feeds WHERE id = $1`, id)
	var rt FeedRuntime
	var mins int
	var cfg, cursor []byte
	if err := row.Scan(&rt.Enabled, &mins, &cfg, &cursor); err != nil {
		return nil, fmt.Errorf("store: get feed runtime: %w", err)
	}
	rt.Interval = time.Duration(mins) * time.Minute
	_ = json.Unmarshal(cfg, &rt.Config)
	_ = json.Unmarshal(cursor, &rt.Cursor)
	return &rt, nil
}

// SaveFeedCursor persists the resumable sync cursor.
func (s *Store) SaveFeedCursor(ctx context.Context, id string, cursor map[string]any) error {
	b, _ := json.Marshal(cursor)
	_, err := s.pool.Exec(ctx, `UPDATE feeds SET cursor = $2, updated_at = now() WHERE id = $1`, id, b)
	if err != nil {
		return fmt.Errorf("store: save cursor: %w", err)
	}
	return nil
}

// SetFeedEnabled toggles a feed.
func (s *Store) SetFeedEnabled(ctx context.Context, id string, enabled bool) error {
	_, err := s.pool.Exec(ctx, `UPDATE feeds SET enabled = $2, updated_at = now() WHERE id = $1`, id, enabled)
	return err
}

// SetFeedInterval updates the sync interval in minutes.
func (s *Store) SetFeedInterval(ctx context.Context, id string, minutes int) error {
	if minutes < 5 {
		minutes = 5
	}
	_, err := s.pool.Exec(ctx, `UPDATE feeds SET interval_minutes = $2, updated_at = now() WHERE id = $1`, id, minutes)
	return err
}

// AbortStaleRuns marks runs left in "running" state by a previous process
// (crash or restart) as failed, so the run history stays truthful.
func (s *Store) AbortStaleRuns(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE feed_runs SET finished_at = now(), status = 'failed',
		       error = 'aborted: server restarted mid-run'
		WHERE status = 'running'`)
	return err
}

// StartRun records the beginning of a sync run and returns its id.
func (s *Store) StartRun(ctx context.Context, feedID, trigger string) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO feed_runs (feed_id, status, trigger) VALUES ($1, 'running', $2)
		RETURNING id`, feedID, trigger).Scan(&id)
	return id, err
}

// FinishRun completes a sync run with outcome and stats.
func (s *Store) FinishRun(ctx context.Context, runID int64, status string, stats map[string]any, errMsg string) error {
	b, _ := json.Marshal(stats)
	if stats == nil {
		b = []byte("{}")
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE feed_runs SET finished_at = now(), status = $2, stats = $3, error = NULLIF($4, '')
		WHERE id = $1`, runID, status, b, errMsg)
	return err
}

// ListFeedRuns returns recent runs for a feed.
func (s *Store) ListFeedRuns(ctx context.Context, feedID string, limit int) ([]FeedRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, feed_id, started_at, finished_at, status, trigger, stats, COALESCE(error,'')
		FROM feed_runs WHERE feed_id = $1 ORDER BY started_at DESC LIMIT $2`, feedID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list feed runs: %w", err)
	}
	defer rows.Close()

	var out []FeedRun
	for rows.Next() {
		var r FeedRun
		var stats []byte
		if err := rows.Scan(&r.ID, &r.FeedID, &r.StartedAt, &r.FinishedAt, &r.Status,
			&r.Trigger, &stats, &r.Error); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(stats, &r.Stats)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Overview stats (verification + future dashboard)
// ---------------------------------------------------------------------------

// CountItem is a label/value aggregation row.
type CountItem struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// Overview aggregates platform-wide counters for the dashboard.
type Overview struct {
	Indicators         int64       `json:"indicators"`
	Indicators24h      int64       `json:"indicators_24h"`
	ThreatActors       int64       `json:"threat_actors"`
	Malware            int64       `json:"malware"`
	Campaigns          int64       `json:"campaigns"`
	AttackPatterns     int64       `json:"attack_patterns"`
	Vulnerabilities    int64       `json:"vulnerabilities"`
	KevCount           int64       `json:"kev_count"`
	Relationships      int64       `json:"relationships"`
	IndicatorsByType   []CountItem `json:"indicators_by_type"`
	IndicatorsBySource []CountItem `json:"indicators_by_source"`
	VulnsBySeverity    []CountItem `json:"vulns_by_severity"`
	LastSyncs          []FeedRun   `json:"last_syncs"`
}

// OverviewStats computes the dashboard aggregation.
func (s *Store) OverviewStats(ctx context.Context) (*Overview, error) {
	o := &Overview{}
	scan := func(dst *int64, q string) error {
		return s.pool.QueryRow(ctx, q).Scan(dst)
	}
	if err := scan(&o.Indicators, `SELECT count(*) FROM indicators`); err != nil {
		return nil, err
	}
	if err := scan(&o.Indicators24h, `SELECT count(*) FROM indicators WHERE valid_from > now() - interval '24 hours'`); err != nil {
		return nil, err
	}
	if err := scan(&o.ThreatActors, `SELECT count(*) FROM threat_actors`); err != nil {
		return nil, err
	}
	if err := scan(&o.Malware, `SELECT count(*) FROM malware`); err != nil {
		return nil, err
	}
	if err := scan(&o.Campaigns, `SELECT count(*) FROM campaigns`); err != nil {
		return nil, err
	}
	if err := scan(&o.AttackPatterns, `SELECT count(*) FROM attack_patterns WHERE NOT revoked`); err != nil {
		return nil, err
	}
	if err := scan(&o.Vulnerabilities, `SELECT count(*) FROM vulnerabilities`); err != nil {
		return nil, err
	}
	if err := scan(&o.KevCount, `SELECT count(*) FROM vulnerabilities WHERE kev`); err != nil {
		return nil, err
	}
	if err := scan(&o.Relationships, `SELECT count(*) FROM relationships`); err != nil {
		return nil, err
	}

	var err error
	if o.IndicatorsByType, err = s.groupCounts(ctx, `SELECT ioc_type, count(*) FROM indicators GROUP BY ioc_type ORDER BY count(*) DESC`); err != nil {
		return nil, err
	}
	if o.IndicatorsBySource, err = s.groupCounts(ctx, `SELECT source_feed, count(*) FROM indicators GROUP BY source_feed ORDER BY count(*) DESC`); err != nil {
		return nil, err
	}
	if o.VulnsBySeverity, err = s.groupCounts(ctx, `SELECT COALESCE(severity,'unknown'), count(*) FROM vulnerabilities GROUP BY severity ORDER BY count(*) DESC`); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (feed_id) feed_id, id, started_at, status, COALESCE(error,'')
		FROM feed_runs ORDER BY feed_id, started_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r FeedRun
		if err := rows.Scan(&r.FeedID, &r.ID, &r.StartedAt, &r.Status, &r.Error); err != nil {
			return nil, err
		}
		o.LastSyncs = append(o.LastSyncs, r)
	}
	return o, rows.Err()
}

func (s *Store) groupCounts(ctx context.Context, q string) ([]CountItem, error) {
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CountItem
	for rows.Next() {
		var it CountItem
		if err := rows.Scan(&it.Label, &it.Count); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// TrendPoint is one day of indicator volume.
type TrendPoint struct {
	Date  string `json:"date"`
	Count int64  `json:"count"`
}

// IndicatorTrend returns daily indicator counts for the last N days.
func (s *Store) IndicatorTrend(ctx context.Context, days int) ([]TrendPoint, error) {
	if days <= 0 || days > 365 {
		days = 30
	}
	rows, err := s.pool.Query(ctx, `
		SELECT to_char(d::date, 'YYYY-MM-DD') AS day, COALESCE(count(i.stix_id), 0)
		FROM generate_series(now()::date - ($1::int - 1), now()::date, interval '1 day') d
		LEFT JOIN indicators i ON i.valid_from::date = d::date
		GROUP BY d ORDER BY d`, days)
	if err != nil {
		return nil, fmt.Errorf("store: indicator trend: %w", err)
	}
	defer rows.Close()
	out := []TrendPoint{}
	for rows.Next() {
		var p TrendPoint
		if err := rows.Scan(&p.Date, &p.Count); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Graph (minimal, for verification of relationships data)
// ---------------------------------------------------------------------------

// GraphEdge is one relationship between two STIX objects.
type GraphEdge struct {
	StixID string `json:"stix_id"`
	Type   string `json:"type"`
	Source string `json:"source"`
	Target string `json:"target"`
}

// GraphNode is a STIX object participating in the graph.
type GraphNode struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// GraphSubgraph returns nodes and edges within `hops` of the given STIX id.
func (s *Store) GraphSubgraph(ctx context.Context, rootID string, hops int, limit int) ([]GraphNode, []GraphEdge, error) {
	if hops <= 0 || hops > 3 {
		hops = 1
	}
	if limit <= 0 || limit > 2000 {
		limit = 500
	}

	// Recursive traversal over relationships from the root, bounded by hops.
	// Nodes closest to the root win when the limit truncates, so the returned
	// subgraph stays connected around the root.
	rows, err := s.pool.Query(ctx, `
		WITH RECURSIVE frontier(node, depth) AS (
			SELECT $1::text, 0
			UNION
			SELECT CASE WHEN r.source_ref = f.node THEN r.target_ref ELSE r.source_ref END,
			       f.depth + 1
			FROM frontier f
			JOIN relationships r ON r.source_ref = f.node OR r.target_ref = f.node
			WHERE f.depth < $2
		)
		SELECT node FROM (
			SELECT node, min(depth) AS d FROM frontier GROUP BY node
		) t ORDER BY d, node LIMIT $3`, rootID, hops, limit)
	if err != nil {
		return nil, nil, fmt.Errorf("store: graph traversal: %w", err)
	}
	ids := map[string]bool{}
	var idList []string
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, nil, err
		}
		if !ids[id] {
			ids[id] = true
			idList = append(idList, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(idList) == 0 {
		return nil, nil, nil
	}

	var nodes []GraphNode
	nodeRows, err := s.pool.Query(ctx, `
		SELECT id, type,
			COALESCE(data->>'name', data->>'value', '')
		FROM stix_objects WHERE id = ANY($1)`, idList)
	if err != nil {
		return nil, nil, err
	}
	defer nodeRows.Close()
	for nodeRows.Next() {
		var n GraphNode
		if err := nodeRows.Scan(&n.ID, &n.Type, &n.Name); err != nil {
			return nil, nil, err
		}
		nodes = append(nodes, n)
	}
	if err := nodeRows.Err(); err != nil {
		return nil, nil, err
	}

	var edges []GraphEdge
	edgeRows, err := s.pool.Query(ctx, `
		SELECT stix_id, relationship_type, source_ref, target_ref
		FROM relationships
		WHERE source_ref = ANY($1) AND target_ref = ANY($1)`, idList)
	if err != nil {
		return nil, nil, err
	}
	defer edgeRows.Close()
	for edgeRows.Next() {
		var e GraphEdge
		if err := edgeRows.Scan(&e.StixID, &e.Type, &e.Source, &e.Target); err != nil {
			return nil, nil, err
		}
		edges = append(edges, e)
	}
	return nodes, edges, edgeRows.Err()
}

// AttackPatternIDByExternalID resolves an ATT&CK technique ID (e.g. T1566)
// to its STIX object ID, or "" when unknown.
func (s *Store) AttackPatternIDByExternalID(ctx context.Context, externalID string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx,
		`SELECT stix_id FROM attack_patterns WHERE external_id = $1 LIMIT 1`, externalID).Scan(&id)
	if err != nil {
		if err == pgx.ErrNoRows {
			return "", nil
		}
		return "", fmt.Errorf("store: attack pattern lookup %s: %w", externalID, err)
	}
	return id, nil
}

// ---------------------------------------------------------------------------
// TAXII 2.1 server support
// ---------------------------------------------------------------------------

// TaxiiObject is one STIX object served over TAXII.
type TaxiiObject struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	Data      json.RawMessage `json:"-"`
	AddedAt   time.Time       `json:"-"`
}

// ListTaxiiObjects returns STIX objects for a collection, optionally filtered
// by type and added_after, newest first.
func (s *Store) ListTaxiiObjects(ctx context.Context, stixType string, addedAfter *time.Time, limit, offset int) ([]TaxiiObject, int64, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	where := []string{"true"}
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if stixType != "" {
		where = append(where, "type = "+arg(stixType))
	}
	if addedAfter != nil {
		where = append(where, "ingested_at > "+arg(*addedAfter))
	}
	base := "FROM stix_objects WHERE " + strings.Join(where, " AND ")

	var total int64
	if err := s.pool.QueryRow(ctx, "SELECT count(*) "+base, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	sql := `SELECT id, type, data, ingested_at ` + base +
		fmt.Sprintf(" ORDER BY ingested_at DESC LIMIT %d OFFSET %d", limit, offset)
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := []TaxiiObject{}
	for rows.Next() {
		var o TaxiiObject
		if err := rows.Scan(&o.ID, &o.Type, &o.Data, &o.AddedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, o)
	}
	return out, total, rows.Err()
}

// ---------------------------------------------------------------------------
// Geo activity stats
// ---------------------------------------------------------------------------

// GeoCountry is one country's aggregated threat activity.
type GeoCountry struct {
	Code string `json:"code"`
	Name string `json:"name"`
	Origins int64 `json:"origins"`
	Targeted int64 `json:"targeted"`
}

// GeoStats is the payload for the map view.
type GeoStats struct {
	Countries   []GeoCountry `json:"countries"`
	GeneratedAt string       `json:"generated_at"`
}

// GetGeoStats aggregates attack origins (IP indicator countries) and
// targeted countries (OTX pulse metadata) in one pass.
func (s *Store) GetGeoStats(ctx context.Context) (*GeoStats, error) {
	origins, err := s.pool.Query(ctx, `
		SELECT country_code, count(*)
		FROM indicators
		WHERE country_code IS NOT NULL AND country_code <> '' AND country_code <> 'XX'
		GROUP BY country_code`)
	if err != nil {
		return nil, fmt.Errorf("store: geo origins: %w", err)
	}
	byCode := map[string]*GeoCountry{}
	for origins.Next() {
		var code string
		var n int64
		if err := origins.Scan(&code, &n); err != nil {
			origins.Close()
			return nil, err
		}
		byCode[code] = &GeoCountry{Code: code, Origins: n}
	}
	origins.Close()
	if err := origins.Err(); err != nil {
		return nil, err
	}

	targeted, err := s.pool.Query(ctx, `
		SELECT c.value, count(*)
		FROM stix_objects s,
		     jsonb_array_elements_text(s.data->'x_tip_targeted_countries') AS c(value)
		WHERE s.type = 'report'
		  AND jsonb_typeof(s.data->'x_tip_targeted_countries') = 'array'
		GROUP BY c.value`)
	if err != nil {
		return nil, fmt.Errorf("store: geo targeted: %w", err)
	}
	for targeted.Next() {
		var code string
		var n int64
		if err := targeted.Scan(&code, &n); err != nil {
			targeted.Close()
			return nil, err
		}
		gc, ok := byCode[code]
		if !ok {
			gc = &GeoCountry{Code: code}
			byCode[code] = gc
		}
		gc.Targeted = n
	}
	targeted.Close()
	if err := targeted.Err(); err != nil {
		return nil, err
	}

	out := make([]GeoCountry, 0, len(byCode))
	for _, gc := range byCode {
		gc.Name = geoip.CountryDisplayName(gc.Code)
		out = append(out, *gc)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Origins+out[i].Targeted > out[j].Origins+out[j].Targeted
	})
	return &GeoStats{Countries: out, GeneratedAt: time.Now().UTC().Format(time.RFC3339)}, nil
}

// BackfillIndicatorGeo resolves country codes for IP indicators that do not
// have one yet. Returns the number of indicators updated. Empty-string
// country marks "resolved but not geo-locatable" so unresolvable IPs are
// never reprocessed.
func (s *Store) BackfillIndicatorGeo(ctx context.Context, resolver *geoip.Resolver, limit int) (int64, error) {
	if resolver == nil || limit <= 0 {
		return 0, nil
	}
	var resolved int64

	for {
		if ctx.Err() != nil {
			return resolved, ctx.Err()
		}
		rows, err := s.pool.Query(ctx, `
			SELECT stix_id, value FROM indicators
			WHERE country_code IS NULL AND ioc_type IN ('ipv4', 'ipv6')
			LIMIT 1000`)
		if err != nil {
			return resolved, fmt.Errorf("store: geo backfill select: %w", err)
		}
		var ids, codes []string
		for rows.Next() {
			var id, ip string
			if err := rows.Scan(&id, &ip); err != nil {
				rows.Close()
				return resolved, err
			}
			cc := resolver.CountryCode(ip)
			if cc == "" {
				cc = "XX" // resolved: no country (private/reserved/unknown)
			}
			ids = append(ids, id)
			codes = append(codes, cc)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return resolved, err
		}
		if len(ids) == 0 {
			break
		}

		tag, err := s.pool.Exec(ctx, `
			UPDATE indicators SET country_code = d.code
			FROM unnest($1::text[], $2::text[]) AS d(stix_id, code)
			WHERE indicators.stix_id = d.stix_id AND indicators.country_code IS NULL`,
			ids, codes)
		if err != nil {
			return resolved, fmt.Errorf("store: geo backfill update: %w", err)
		}
		resolved += tag.RowsAffected()
		if resolved >= int64(limit) {
			break
		}
	}

	// "XX" markers are unknowns, not real countries.
	return resolved, nil
}

// PatchReportTargetedCountries writes ISO country codes onto an OTX report
// object without touching its version (the data arrived with the original
// ingest; this only adds derived metadata).
func (s *Store) PatchReportTargetedCountries(ctx context.Context, reportStixID string, codes []string) error {
	if len(codes) == 0 {
		return nil
	}
	b, _ := json.Marshal(codes)
	_, err := s.pool.Exec(ctx, `
		UPDATE stix_objects
		SET data = jsonb_set(data, '{x_tip_targeted_countries}', $2::jsonb, true)
		WHERE id = $1 AND type = 'report'`, reportStixID, b)
	if err != nil {
		return fmt.Errorf("store: patch report targeted countries: %w", err)
	}
	return nil
}

// GeoEvent is one recently ingested, geo-attributed indicator — the unit of
// the live attack stream (origin country → targeted country).
type GeoEvent struct {
	StixID     string    `json:"stix_id"`
	Value      string    `json:"value"`
	IOCType    string    `json:"ioc_type"`
	OriginCode string    `json:"origin_code"`
	TargetCode string    `json:"target_code"`
	Timestamp  time.Time `json:"timestamp"`
}

// GetGeoEvents returns geo-attributed indicators ingested since the given
// time, newest first. Target country comes from the OTX pulse (report) that
// references the indicator.
func (s *Store) GetGeoEvents(ctx context.Context, since time.Time, limit int) ([]GeoEvent, error) {
	if limit <= 0 || limit > 300 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT i.stix_id, i.value, i.ioc_type, i.country_code, so.ingested_at,
		       COALESCE((
		           SELECT c.value
		           FROM stix_objects r,
		                jsonb_array_elements_text(r.data->'x_tip_targeted_countries') AS c(value)
		           WHERE r.type = 'report'
		             AND r.data->'object_refs' ? i.stix_id
		             AND jsonb_typeof(r.data->'x_tip_targeted_countries') = 'array'
		           LIMIT 1
		       ), '')
		FROM indicators i
		JOIN stix_objects so ON so.id = i.stix_id
		WHERE so.ingested_at > $1
		  AND i.country_code IS NOT NULL AND i.country_code <> '' AND i.country_code <> 'XX'
		ORDER BY so.ingested_at DESC
		LIMIT $2`, since, limit)
	if err != nil {
		return nil, fmt.Errorf("store: geo events: %w", err)
	}
	defer rows.Close()

	out := []GeoEvent{}
	for rows.Next() {
		var ev GeoEvent
		var target string
		if err := rows.Scan(&ev.StixID, &ev.Value, &ev.IOCType, &ev.OriginCode, &ev.Timestamp, &target); err != nil {
			return nil, err
		}
		ev.TargetCode = target
		out = append(out, ev)
	}
	return out, rows.Err()
}

// LinkSubTechniques fills attack_patterns.parent_id for sub-techniques by
// matching the parent external ID (T1566.001 -> T1566).
func (s *Store) LinkSubTechniques(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE attack_patterns sub
		SET parent_id = parent.stix_id
		FROM attack_patterns parent
		WHERE sub.is_subtechnique
		  AND sub.parent_id IS NULL
		  AND sub.external_id LIKE 'T%.%'
		  AND parent.external_id = split_part(sub.external_id, '.', 1)`)
	if err != nil {
		return 0, fmt.Errorf("store: link sub-techniques: %w", err)
	}
	return tag.RowsAffected(), nil
}
