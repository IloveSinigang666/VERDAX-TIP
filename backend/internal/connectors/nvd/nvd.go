// Package nvd ingests CVEs from the NIST NVD CVE API 2.0, with a full
// backfill on first run and incremental pulls by lastModified afterwards.
package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"tip/backend/internal/connectors"
	"tip/backend/internal/store"
	"tip/backend/internal/stix"
)

const apiBase = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// Connector implements connectors.Connector.
type Connector struct {
	apiKey string
}

// New creates the NVD connector. The API key is optional but raises the rate
// limit from 5 to 50 requests per 30 seconds.
func New(apiKey string) *Connector { return &Connector{apiKey: apiKey} }

// ID implements Connector.
func (c *Connector) ID() string { return connectors.FeedNVD }

// Run implements Connector.
func (c *Connector) Run(ctx context.Context, rc *connectors.RunContext) (connectors.Result, error) {
	delay := time.Duration(rc.CfgFloat("request_delay_ms", c.defaultDelay())) * time.Millisecond
	pageSize := rc.CfgInt("results_per_page", 2000)

	headers := map[string]string{}
	if c.apiKey != "" {
		headers["apiKey"] = c.apiKey
	}

	// Cursor: last modification timestamp already ingested. The first run
	// (no cursor) does a full backfill without date filters.
	lastMod := ""
	if v, ok := rc.Cursor["last_modified"].(string); ok {
		lastMod = v
	}

	stats := map[string]any{
		"mode":          map[bool]string{true: "incremental", false: "backfill"}[lastMod != ""],
		"pages":         0,
		"cves":          0,
		"upserted":      0,
		"stix_objects":  0,
		"skipped_stix":  0,
		"total_results": 0,
	}
	newCursor := map[string]any{}
	if lastMod != "" {
		newCursor["last_modified"] = lastMod
	}

	startIndex := 0
	for {
		if ctx.Err() != nil {
			// Persist progress before bailing out so restarts resume.
			_ = rc.Store.SaveFeedCursor(ctx, connectors.FeedNVD, newCursor)
			return connectors.Result{Stats: stats, Cursor: newCursor}, ctx.Err()
		}

		q := url.Values{}
		q.Set("resultsPerPage", strconv.Itoa(pageSize))
		q.Set("startIndex", strconv.Itoa(startIndex))
		if lastMod != "" {
			// Small overlap to catch late updates; API caps the window at
			// 120 days, which incremental gaps never approach.
			q.Set("lastModStartDate", subtractMinutes(lastMod, 2))
			q.Set("lastModEndDate", stix.FormatTime(time.Now()))
		}
		query := apiBase + "?" + q.Encode()

		_, body, err := rc.DoGet(ctx, query, headers)
		if err != nil {
			return connectors.Result{Stats: stats, Cursor: newCursor}, fmt.Errorf("nvd: fetch page %d: %w", startIndex, err)
		}

		page, err := parsePage(body)
		if err != nil {
			return connectors.Result{Stats: stats, Cursor: newCursor}, fmt.Errorf("nvd: parse page %d: %w", startIndex, err)
		}

		if len(page.Vulnerabilities) > 0 {
			objs, rows := convert(page)
			st, err := rc.Store.UpsertStixObjects(ctx, objs, connectors.FeedNVD)
			if err != nil {
				return connectors.Result{Stats: stats, Cursor: newCursor}, fmt.Errorf("nvd: upsert page %d: %w", startIndex, err)
			}
			merged, err := rc.Store.MergeVulnerabilities(ctx, rows)
			if err != nil {
				return connectors.Result{Stats: stats, Cursor: newCursor}, fmt.Errorf("nvd: merge page %d: %w", startIndex, err)
			}
			connectors.BumpInt(stats, "pages", 1)
			connectors.BumpInt(stats, "cves", len(rows))
			connectors.BumpInt(stats, "upserted", int(merged))
			connectors.BumpInt(stats, "stix_objects", int(st["stix_objects"]))
			connectors.BumpInt(stats, "skipped_stix", int(st["skipped"]))
		} else {
			stats["pages"] = stats["pages"].(int) + 1
		}
		stats["total_results"] = page.TotalResults

		startIndex += pageSize
		if startIndex >= page.TotalResults || len(page.Vulnerabilities) == 0 {
			break
		}

		select {
		case <-ctx.Done():
			return connectors.Result{Stats: stats, Cursor: newCursor}, ctx.Err()
		case <-time.After(delay):
		}
	}

	// First successful backfill switches the feed to incremental mode.
	if lastMod == "" {
		newCursor["last_modified"] = stix.FormatTime(time.Now())
	}
	if err := rc.Store.SaveFeedCursor(ctx, connectors.FeedNVD, newCursor); err != nil {
		return connectors.Result{Stats: stats, Cursor: newCursor}, err
	}

	rc.Log.Info("nvd: sync complete", "mode", stats["mode"], "pages", stats["pages"], "cves", stats["cves"])
	return connectors.Result{Stats: stats, Cursor: newCursor}, nil
}

func (c *Connector) defaultDelay() float64 {
	if c.apiKey != "" {
		return 700 // 50 req / 30s quota
	}
	return 6500 // 5 req / 30s anonymous quota
}

func subtractMinutes(iso string, mins int) string {
	t, err := stix.ParseTime(iso)
	if err != nil {
		return stix.FormatTime(time.Now())
	}
	return stix.FormatTime(t.Add(-time.Duration(mins) * time.Minute))
}

// ---------------------------------------------------------------------------
// NVD API 2.0 response model (only the fields we consume)
// ---------------------------------------------------------------------------

type apiPage struct {
	ResultsPerPage  int            `json:"resultsPerPage"`
	StartIndex      int            `json:"startIndex"`
	TotalResults    int            `json:"totalResults"`
	Vulnerabilities []apiCveWrap   `json:"vulnerabilities"`
}

type apiCveWrap struct {
	CVE apiCVE `json:"cve"`
}

type apiCVE struct {
	ID           string        `json:"id"`
	SourceID     string        `json:"sourceIdentifier"`
	Published    string        `json:"published"`
	LastModified string        `json:"lastModified"`
	VulnStatus   string        `json:"vulnStatus"`
	Descriptions []apiDesc     `json:"descriptions"`
	Metrics      apiMetrics    `json:"metrics"`
	Weaknesses   []apiWeakness `json:"weaknesses"`
	References   []apiRef      `json:"references"`
}

type apiDesc struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type apiMetrics struct {
	CVSSv40 []apiCvssMetric `json:"cvssMetricV40"`
	CVSSv31 []apiCvssMetric `json:"cvssMetricV31"`
	CVSSv30 []apiCvssMetric `json:"cvssMetricV30"`
	CVSSv2  []apiCvssMetric `json:"cvssMetricV2"`
}

type apiCvssMetric struct {
	Type     string `json:"type"` // Primary | Secondary
	Source   string `json:"source"`
	BaseSev  string `json:"baseSeverity"` // present on v2 metrics too
	CvssData struct {
		Version     string      `json:"version"`
		VectorString string     `json:"vectorString"`
		BaseScore   float64     `json:"baseScore"`
		BaseSev     interface{} `json:"baseSeverity"` // string on v3/v4
	} `json:"cvssData"`
}

type apiWeakness struct {
	Source      string   `json:"source"`
	Type        string   `json:"type"`
	Description []apiDesc `json:"description"`
}

type apiRef struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}

func parsePage(body []byte) (*apiPage, error) {
	var p apiPage
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// convert maps an NVD page to STIX vulnerability objects plus typed rows.
func convert(page *apiPage) ([]stix.Object, []store.Vulnerability) {
	objs := make([]stix.Object, 0, len(page.Vulnerabilities))
	rows := make([]store.Vulnerability, 0, len(page.Vulnerabilities))

	for _, w := range page.Vulnerabilities {
		cve := w.CVE
		if cve.ID == "" || !strings.HasPrefix(cve.ID, "CVE-") {
			continue
		}
		desc := pickDescription(cve.Descriptions)

		published := parseOrZero(cve.Published)
		modified := parseOrZero(cve.LastModified)
		if modified.IsZero() {
			modified = published
		}
		if published.IsZero() {
			published = modified
		}
		if published.IsZero() {
			published = time.Now().UTC()
		}

		score, vector, version, severity := pickCVSS(cve.Metrics)
		cwes := pickCWEs(cve.Weaknesses)
		refs := pickRefs(cve.References)

		id := stix.DeterministicID(stix.TypeVulnerability, "nvd:cve:"+cve.ID)
		obj := stix.NewObject(stix.TypeVulnerability, id, published, modified)
		obj["name"] = cve.ID
		if desc != "" {
			obj["description"] = desc
		}
		obj["external_references"] = []any{map[string]any{
			"source_name": "cve",
			"external_id": cve.ID,
			"url":         "https://nvd.nist.gov/vuln/detail/" + cve.ID,
		}}
		if len(cwes) > 0 {
			obj["x_cwe_ids"] = toAnySlice(cwes)
		}
		if score != nil {
			obj["x_cvss_base_score"] = *score
			obj["x_cvss_vector"] = vector
			obj["x_cvss_version"] = version
		}
		objs = append(objs, obj)

		rows = append(rows, store.Vulnerability{
			CVEID:        cve.ID,
			StixID:       id,
			Description:  desc,
			Published:    tsPtr(published),
			LastModified: tsPtr(modified),
			Status:       cve.VulnStatus,
			CVSSScore:    score,
			CVSSVector:   vector,
			CVSSVersion:  version,
			Severity:     severity,
			CWEs:         nz(cwes),
			Refs:         nz(refs),
		})
	}
	return objs, rows
}

func pickDescription(descs []apiDesc) string {
	for _, d := range descs {
		if d.Lang == "en" && strings.TrimSpace(d.Value) != "" {
			return d.Value
		}
	}
	if len(descs) > 0 {
		return descs[0].Value
	}
	return ""
}

// pickCVSS selects the best CVSS record: the primary metric of the highest
// version, falling back to any available metric.
func pickCVSS(m apiMetrics) (score *float64, vector, version, severity string) {
	groups := [][]apiCvssMetric{m.CVSSv40, m.CVSSv31, m.CVSSv30, m.CVSSv2}

	for _, primaryOnly := range []bool{true, false} {
		for _, g := range groups {
			for _, metric := range g {
				if primaryOnly && !strings.EqualFold(metric.Type, "Primary") {
					continue
				}
				s := metric.CvssData.BaseScore
				if s == 0 {
					continue
				}
				sc := s
				sev := severityOf(metric)
				return &sc, metric.CvssData.VectorString, metric.CvssData.Version, sev
			}
		}
	}
	return nil, "", "", ""
}

func severityOf(metric apiCvssMetric) string {
	switch v := metric.CvssData.BaseSev.(type) {
	case string:
		if v != "" {
			return strings.ToUpper(v)
		}
	}
	if metric.BaseSev != "" {
		return strings.ToUpper(metric.BaseSev)
	}
	return deriveSeverity(metric.CvssData.BaseScore)
}

func deriveSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "NONE"
	}
}

func pickCWEs(ws []apiWeakness) []string {
	seen := map[string]bool{}
	var out []string
	for _, w := range ws {
		for _, d := range w.Description {
			v := strings.TrimSpace(d.Value)
			if strings.HasPrefix(v, "CWE-") && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

func pickRefs(refs []apiRef) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range refs {
		if r.URL == "" || seen[r.URL] {
			continue
		}
		seen[r.URL] = true
		out = append(out, r.URL)
		if len(out) >= 25 {
			break
		}
	}
	return out
}

func parseOrZero(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := stix.ParseTime(s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func tsPtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// nz converts nil slices to empty slices for NOT NULL text[] columns.
func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func toAnySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
