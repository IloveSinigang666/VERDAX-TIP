// Package kev ingests the CISA Known Exploited Vulnerabilities catalog.
package kev

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"tip/backend/internal/connectors"
	"tip/backend/internal/store"
	"tip/backend/internal/stix"
)

const defaultURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// Connector implements connectors.Connector.
type Connector struct{}

// New creates the KEV connector.
func New() *Connector { return &Connector{} }

// ID implements Connector.
func (c *Connector) ID() string { return connectors.FeedKEV }

type catalog struct {
	Title          string  `json:"title"`
	CatalogVersion string  `json:"catalogVersion"`
	DateReleased   string  `json:"dateReleased"`
	Count          int     `json:"count"`
	Vulnerabilities []entry `json:"vulnerabilities"`
}

type entry struct {
	CVEID                      string   `json:"cveID"`
	VendorProject              string   `json:"vendorProject"`
	Product                    string   `json:"product"`
	VulnerabilityName          string   `json:"vulnerabilityName"`
	DateAdded                  string   `json:"dateAdded"`
	ShortDescription           string   `json:"shortDescription"`
	RequiredAction             string   `json:"requiredAction"`
	DueDate                    string   `json:"dueDate"`
	KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
	Notes                      string   `json:"notes"`
	CWEs                       []string `json:"cwes"`
}

// Run implements Connector: fetch the catalog and flag known-exploited CVEs.
// KEV is a small catalog (~1.5k entries), so every run is a full refresh.
func (c *Connector) Run(ctx context.Context, rc *connectors.RunContext) (connectors.Result, error) {
	url := rc.CfgString("url", defaultURL)

	rc.Log.Info("kev: fetching catalog", "url", url)
	_, body, err := rc.DoGet(ctx, url, nil)
	if err != nil {
		return connectors.Result{}, fmt.Errorf("kev: fetch: %w", err)
	}

	var cat catalog
	if err := json.Unmarshal(body, &cat); err != nil {
		return connectors.Result{}, fmt.Errorf("kev: parse catalog: %w", err)
	}

	entries := make([]store.KevEntry, 0, len(cat.Vulnerabilities))
	for _, e := range cat.Vulnerabilities {
		if e.CVEID == "" {
			continue
		}
		ke := store.KevEntry{
			CVEID:      e.CVEID,
			Ransomware: e.KnownRansomwareCampaignUse == "Known",
			Desc:       e.ShortDescription,
		}
		if t, err := stix.ParseTime(e.DateAdded); err == nil {
			ke.DateAdded = &t
		}
		if t, err := stix.ParseTime(e.DueDate); err == nil {
			ke.DueDate = &t
		}
		raw, _ := json.Marshal(e)
		ke.Data = raw
		entries = append(entries, ke)
	}

	merged, err := rc.Store.MergeKevEntries(ctx, entries)
	if err != nil {
		return connectors.Result{}, fmt.Errorf("kev: merge: %w", err)
	}

	stats := map[string]any{
		"catalog_version": cat.CatalogVersion,
		"date_released":   cat.DateReleased,
		"entries":         len(entries),
		"upserted":        merged,
	}
	rc.Log.Info("kev: sync complete", "entries", len(entries), "upserted", merged)

	return connectors.Result{
		Stats:  stats,
		Cursor: map[string]any{"catalog_version": cat.CatalogVersion, "synced_at": stix.FormatTime(time.Now())},
	}, nil
}
