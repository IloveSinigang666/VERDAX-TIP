// Package attack ingests the MITRE ATT&CK STIX 2.1 bundles published by the
// attack-stix-data project (the official data source listed at
// attack.mitre.org/resources/attack-data-and-tools).
package attack

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	"tip/backend/internal/connectors"
	"tip/backend/internal/stix"
	"tip/backend/internal/store"
)

var defaultBundles = []string{
	"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
	"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
	"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json",
}

// batchSize bounds memory: objects are streamed to the store in chunks.
const batchSize = 2000

// Connector implements connectors.Connector.
type Connector struct{}

// New creates the ATT&CK connector.
func New() *Connector { return &Connector{} }

// ID implements Connector.
func (c *Connector) ID() string { return connectors.FeedATTACK }

// Run implements Connector: download each domain bundle, stream objects to
// the store in batches, then link sub-techniques to their parents.
func (c *Connector) Run(ctx context.Context, rc *connectors.RunContext) (connectors.Result, error) {
	bundles := defaultBundles
	if raw, ok := rc.Config["bundles"].([]any); ok && len(raw) > 0 {
		bundles = nil
		for _, b := range raw {
			if s, ok := b.(string); ok && s != "" {
				bundles = append(bundles, s)
			}
		}
	}

	stats := map[string]any{}
	domains := []string{}

	for _, bundleURL := range bundles {
		if ctx.Err() != nil {
			return connectors.Result{}, ctx.Err()
		}
		domain := domainName(bundleURL)
		rc.Log.Info("attack: downloading bundle", "domain", domain)

		_, body, err := rc.DoGet(ctx, bundleURL, nil)
		if err != nil {
			return connectors.Result{}, fmt.Errorf("attack: fetch %s: %w", domain, err)
		}

		start := time.Now()
		batchStats, err := ingestBundle(ctx, rc, body)
		if err != nil {
			return connectors.Result{}, fmt.Errorf("attack: ingest %s: %w", domain, err)
		}
		for k, v := range batchStats {
			if k == "skipped" {
				stats[domain+"_skipped"] = v
				continue
			}
			stats[domain+"_"+k] = v
		}
		domains = append(domains, domain)
		rc.Log.Info("attack: bundle ingested", "domain", domain, "took", time.Since(start).Round(time.Millisecond).String())
	}

	// Link sub-techniques to parent techniques via their external IDs
	// (T1566.001 -> T1566). ATT&CK bundles do not carry that as a property.
	linked, err := rc.Store.LinkSubTechniques(ctx)
	if err != nil {
		return connectors.Result{}, fmt.Errorf("attack: link sub-techniques: %w", err)
	}
	stats["subtechniques_linked"] = linked

	rc.Log.Info("attack: sync complete", "domains", strings.Join(domains, ","), "subtechniques_linked", linked)
	return connectors.Result{
		Stats:  stats,
		Cursor: map[string]any{"domains": domains, "synced_at": stix.FormatTime(time.Now())},
	}, nil
}

// ingestBundle streams the bundle into the store in bounded batches.
func ingestBundle(ctx context.Context, rc *connectors.RunContext, body []byte) (store.Stats, error) {
	totals := store.Stats{}
	batch := make([]stix.Object, 0, batchSize)
	var skipped int64

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		st, err := rc.Store.UpsertStixObjects(ctx, batch, connectors.FeedATTACK)
		if err != nil {
			return err
		}
		for k, v := range st {
			if k == "skipped" {
				skipped += v
				continue
			}
			totals[k] += v
		}
		batch = batch[:0]
		return nil
	}

	err := stix.StreamBundle(bytes.NewReader(body), func(obj stix.Object) error {
		if !wanted(obj.Type()) {
			skipped++
			return nil
		}
		batch = append(batch, obj)
		if len(batch) >= batchSize {
			return flush()
		}
		return nil
	})
	if err != nil {
		return totals, err
	}
	if err := flush(); err != nil {
		return totals, err
	}
	totals["skipped"] = skipped
	return totals, nil
}

// wanted reports whether the object type is ingested from ATT&CK bundles.
func wanted(t string) bool {
	switch t {
	case stix.TypeAttackPattern, stix.TypeIntrusionSet, stix.TypeMalware,
		stix.TypeTool, stix.TypeCampaign, stix.TypeRelationship,
		stix.TypeIdentity, stix.TypeMarkingDef, stix.TypeCourseOfAction:
		return true
	default:
		return false
	}
}

func domainName(bundleURL string) string {
	s := bundleURL
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSuffix(strings.TrimSuffix(s, ".json"), "-attack")
}
