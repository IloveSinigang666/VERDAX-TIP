package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// dedupByKey drops duplicate rows sharing the same conflict key at keyIdx
// (first wins), so a merge never touches the same row twice.
func dedupByKey(rows [][]any, keyIdx int) [][]any {
	seen := make(map[string]bool, len(rows))
	out := make([][]any, 0, len(rows))
	for _, r := range rows {
		k, _ := r[keyIdx].(string)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	return out
}

// Vulnerability is a normalized CVE row produced by the NVD connector.
type Vulnerability struct {
	CVEID        string
	StixID       string
	Description  string
	Published    *time.Time
	LastModified *time.Time
	Status       string
	CVSSScore    *float64
	CVSSVector   string
	CVSSVersion  string
	Severity     string
	CWEs         []string
	Refs         []string
}

var vulnSpec = mergeSpec{
	table:   "vulnerabilities",
	staging: "stg_vulnerabilities",
	cols: []colDef{
		{"cve_id", "text"}, {"stix_id", "text"}, {"description", "text"},
		{"published", "timestamptz"}, {"last_modified", "timestamptz"},
		{"status", "text"}, {"cvss_score", "numeric"}, {"cvss_vector", "text"},
		{"cvss_version", "text"}, {"severity", "text"}, {"cwes", "text[]"},
		{"refs", "text[]"}, {"source_feed", "text"},
	},
	conflict: "(cve_id)",
	set: []string{
		"description = COALESCE(EXCLUDED.description, vulnerabilities.description)",
		"published = COALESCE(EXCLUDED.published, vulnerabilities.published)",
		"last_modified = COALESCE(EXCLUDED.last_modified, vulnerabilities.last_modified)",
		"status = COALESCE(EXCLUDED.status, vulnerabilities.status)",
		"cvss_score = COALESCE(EXCLUDED.cvss_score, vulnerabilities.cvss_score)",
		"cvss_vector = COALESCE(EXCLUDED.cvss_vector, vulnerabilities.cvss_vector)",
		"cvss_version = COALESCE(EXCLUDED.cvss_version, vulnerabilities.cvss_version)",
		"severity = COALESCE(EXCLUDED.severity, vulnerabilities.severity)",
		"cwes = CASE WHEN array_length(EXCLUDED.cwes, 1) > 0 THEN EXCLUDED.cwes ELSE vulnerabilities.cwes END",
		"refs = CASE WHEN array_length(EXCLUDED.refs, 1) > 0 THEN EXCLUDED.refs ELSE vulnerabilities.refs END",
		"stix_id = COALESCE(vulnerabilities.stix_id, EXCLUDED.stix_id)",
		"source_feed = CASE WHEN vulnerabilities.source_feed = '' THEN EXCLUDED.source_feed ELSE vulnerabilities.source_feed END",
	},
	// No guard column: NVD rows always refresh, enrichment columns are merged
	// with COALESCE so EPSS/KEV data is never clobbered.
}

// vulnMergeLockKey serializes all merges into the vulnerabilities table:
// NVD, EPSS and KEV run concurrently and big COPY+MERGE transactions touching
// the same rows in different orders can deadlock without this.
const vulnMergeLockKey = 918273645

func (s *Store) lockVulnMerge(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, vulnMergeLockKey)
	return err
}

// MergeVulnerabilities upserts CVE rows (NVD connector). Existing EPSS/KEV
// enrichment on those rows is preserved.
func (s *Store) MergeVulnerabilities(ctx context.Context, vulns []Vulnerability) (int64, error) {
	rows := make([][]any, 0, len(vulns))
	for _, v := range vulns {
		if v.CVEID == "" {
			continue
		}
		rows = append(rows, []any{
			v.CVEID, v.StixID, v.Description, v.Published, v.LastModified,
			v.Status, v.CVSSScore, v.CVSSVector, v.CVSSVersion, v.Severity,
			v.CWEs, v.Refs, "nvd",
		})
	}
	rows = dedupByKey(rows, 0)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.lockVulnMerge(ctx, tx); err != nil {
		return 0, err
	}

	n, err := mergeRows(ctx, tx, vulnSpec, rows)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}

// EpssScore is one row of the daily FIRST EPSS export.
type EpssScore struct {
	CVEID      string
	Score      float64
	Percentile float64
	Date       time.Time
}

var epssSpec = mergeSpec{
	table:   "vulnerabilities",
	staging: "stg_epss",
	cols: []colDef{
		{"cve_id", "text"}, {"epss_score", "numeric"}, {"epss_percentile", "numeric"},
		{"epss_updated_at", "timestamptz"},
	},
	conflict: "(cve_id)",
	set: []string{
		"epss_score = EXCLUDED.epss_score",
		"epss_percentile = EXCLUDED.epss_percentile",
		"epss_updated_at = EXCLUDED.epss_updated_at",
	},
}

// MergeEpssScores upserts EPSS scores, creating shell rows for CVEs that
// have not been ingested from NVD yet.
func (s *Store) MergeEpssScores(ctx context.Context, scores []EpssScore) (int64, error) {
	rows := make([][]any, 0, len(scores))
	for _, sc := range scores {
		if sc.CVEID == "" {
			continue
		}
		rows = append(rows, []any{sc.CVEID, sc.Score, sc.Percentile, sc.Date})
	}
	rows = dedupByKey(rows, 0)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.lockVulnMerge(ctx, tx); err != nil {
		return 0, err
	}

	n, err := mergeRows(ctx, tx, epssSpec, rows)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}

// KevEntry is one entry of the CISA Known Exploited Vulnerabilities catalog.
type KevEntry struct {
	CVEID      string
	DateAdded  *time.Time
	DueDate    *time.Time
	Ransomware bool
	Data       []byte // full catalog entry as JSON
	Desc       string
}

var kevSpec = mergeSpec{
	table:   "vulnerabilities",
	staging: "stg_kev",
	cols: []colDef{
		{"cve_id", "text"}, {"kev", "boolean"}, {"kev_date_added", "timestamptz"},
		{"kev_due_date", "timestamptz"}, {"kev_ransomware", "boolean"},
		{"kev_data", "jsonb"}, {"description", "text"},
	},
	conflict: "(cve_id)",
	set: []string{
		"kev = true",
		"kev_date_added = EXCLUDED.kev_date_added",
		"kev_due_date = EXCLUDED.kev_due_date",
		"kev_ransomware = EXCLUDED.kev_ransomware",
		"kev_data = EXCLUDED.kev_data",
		"description = COALESCE(vulnerabilities.description, EXCLUDED.description)",
	},
}

// MergeKevEntries flags CVEs as known-exploited, creating shell rows for
// CVEs that have not been ingested from NVD yet.
func (s *Store) MergeKevEntries(ctx context.Context, entries []KevEntry) (int64, error) {
	rows := make([][]any, 0, len(entries))
	for _, e := range entries {
		if e.CVEID == "" {
			continue
		}
		rows = append(rows, []any{
			e.CVEID, true, e.DateAdded, e.DueDate, e.Ransomware, e.Data, e.Desc,
		})
	}
	rows = dedupByKey(rows, 0)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.lockVulnMerge(ctx, tx); err != nil {
		return 0, err
	}

	n, err := mergeRows(ctx, tx, kevSpec, rows)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}

// KevCVEs returns all CVE IDs currently flagged in KEV.
func (s *Store) KevCVEs(ctx context.Context) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT cve_id FROM vulnerabilities WHERE kev`)
	if err != nil {
		return nil, fmt.Errorf("store: kev cves: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var cve string
		if err := rows.Scan(&cve); err != nil {
			return nil, err
		}
		out[cve] = true
	}
	return out, rows.Err()
}
