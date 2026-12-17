// Package epss ingests the daily FIRST Exploit Prediction Scoring System
// (EPSS) scores for all CVEs.
package epss

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"tip/backend/internal/connectors"
	"tip/backend/internal/store"
	"tip/backend/internal/stix"
)

// The official daily export, published by Empirical Security on behalf of
// the FIRST EPSS SIG (https://www.first.org/epss/data). The URL redirects.
const defaultURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

// Connector implements connectors.Connector.
type Connector struct{}

// New creates the EPSS connector.
func New() *Connector { return &Connector{} }

// ID implements Connector.
func (c *Connector) ID() string { return connectors.FeedEPSS }

// Run implements Connector: download the current scores CSV, parse ~240k
// rows and bulk-merge them into the vulnerabilities table.
func (c *Connector) Run(ctx context.Context, rc *connectors.RunContext) (connectors.Result, error) {
	url := rc.CfgString("url", defaultURL)

	rc.Log.Info("epss: downloading scores", "url", url)
	_, body, err := rc.DoGet(ctx, url, nil)
	if err != nil {
		return connectors.Result{}, fmt.Errorf("epss: fetch: %w", err)
	}

	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return connectors.Result{}, fmt.Errorf("epss: gzip: %w", err)
	}
	defer gz.Close()

	scores, err := parseCSV(ctx, gz)
	if err != nil {
		return connectors.Result{}, fmt.Errorf("epss: parse: %w", err)
	}
	if ctx.Err() != nil {
		return connectors.Result{}, ctx.Err()
	}

	start := time.Now()
	total := 0
	// Merge in chunks so a failure mid-way keeps earlier chunks.
	const chunk = 20000
	for i := 0; i < len(scores); i += chunk {
		end := i + chunk
		if end > len(scores) {
			end = len(scores)
		}
		n, err := rc.Store.MergeEpssScores(ctx, scores[i:end])
		if err != nil {
			return connectors.Result{}, fmt.Errorf("epss: merge: %w", err)
		}
		total += int(n)
	}

	stats := map[string]any{
		"scores":     len(scores),
		"upserted":   total,
		"merge_secs": time.Since(start).Seconds(),
	}
	rc.Log.Info("epss: sync complete", "scores", len(scores), "upserted", total)

	return connectors.Result{
		Stats:  stats,
		Cursor: map[string]any{"score_date": scoreDate(scores), "synced_at": stix.FormatTime(time.Now())},
	}, nil
}

// parseCSV parses the EPSS export: comment lines start with '#', the header
// row is "cve,epss,epss_percentile,date" (with or without a leading '#').
func parseCSV(ctx context.Context, r io.Reader) ([]store.EpssScore, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true

	var out []store.EpssScore
	headerSeen := false
	date := time.Now().UTC()

	for {
		record, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			// Tolerate stray malformed lines.
			continue
		}
		if len(record) < 3 {
			continue
		}
		first := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(record[0])), "#")
		if !headerSeen {
			if first == "cve" || strings.HasPrefix(first, "cve,") {
				headerSeen = true
				if len(record) >= 4 {
					if d, err := time.Parse("2006-01-02", strings.TrimSpace(record[3])); err == nil {
						date = d
					}
				}
			}
			continue
		}
		if !strings.HasPrefix(first, "cve-") {
			continue
		}
		score, err := strconv.ParseFloat(strings.TrimSpace(record[1]), 64)
		if err != nil {
			continue
		}
		pct := 0.0
		if len(record) >= 3 {
			pct, _ = strconv.ParseFloat(strings.TrimSpace(record[2]), 64)
		}
		out = append(out, store.EpssScore{
			CVEID:      strings.TrimSpace(record[0]),
			Score:      score,
			Percentile: pct,
			Date:       date,
		})

		// Periodically yield so long downloads remain cancellable.
		if len(out)%50000 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if !headerSeen {
		return nil, fmt.Errorf("epss: header row not found")
	}
	return out, nil
}

func scoreDate(scores []store.EpssScore) string {
	if len(scores) == 0 {
		return ""
	}
	return scores[0].Date.Format("2006-01-02")
}
