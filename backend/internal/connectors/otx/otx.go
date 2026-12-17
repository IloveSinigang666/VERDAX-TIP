// Package otx ingests subscribed pulses from AlienVault OTX and normalizes
// them to STIX 2.1: pulse -> report, indicators -> indicator SDOs, adversary
// -> threat-actor, malware families -> malware, ATT&CK ids -> cross-links to
// attack-patterns ingested from the ATT&CK feed.
package otx

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"tip/backend/internal/connectors"
	"tip/backend/internal/geoip"
	"tip/backend/internal/stix"
)

const apiBase = "https://otx.alienvault.com/api/v1"

// indicatorTypesFilter limits which OTX indicator types we ingest.
const indicatorTypesFilter = "IPv4,IPv6,domain,hostname,url,URI,FileHash-MD5,FileHash-SHA1,FileHash-SHA256,email,filepath"

// Connector implements connectors.Connector.
type Connector struct {
	apiKey string
}

// New creates the OTX connector. Requires a free OTX API key.
func New(apiKey string) *Connector { return &Connector{apiKey: apiKey} }

// ID implements Connector.
func (c *Connector) ID() string { return connectors.FeedOTX }

type pulseList struct {
	Count   int      `json:"count"`
	Next    string   `json:"next"`
	Results []pulse  `json:"results"`
}

type pulse struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Description      string          `json:"description"`
	AuthorName       string          `json:"author_name"`
	Adversary        string          `json:"adversary"`
	TLP              string          `json:"tlp"`
	Tags             []string        `json:"tags"`
	Industries       []string        `json:"industries"`
	References       []string        `json:"references"`
	AttackIDs        json.RawMessage `json:"attack_ids"`
	MalwareFamilies  json.RawMessage `json:"malware_families"`
	TargetedCountries []string       `json:"targeted_countries"`
	IndicatorCount   int             `json:"indicator_count"`
	Created          string          `json:"created"`
	Modified         string          `json:"modified"`
}

type indicatorPage struct {
	Count   int             `json:"count"`
	Results []apiIndicator  `json:"results"`
}

type apiIndicator struct {
	Indicator   string `json:"indicator"`
	Type        string `json:"type"`
	Description string `json:"description"`
	Title       string `json:"title"`
	Content     string `json:"content"`
	Created     string `json:"created"`
}

// Run implements Connector.
func (c *Connector) Run(ctx context.Context, rc *connectors.RunContext) (connectors.Result, error) {
	if c.apiKey == "" {
		return connectors.Result{}, fmt.Errorf("otx: OTX_API_KEY is not configured (free key at https://otx.alienvault.com)")
	}
	headers := map[string]string{"X-OTX-API-KEY": c.apiKey}

	modifiedSince, _ := rc.Cursor["modified_since"].(string)
	startPage := 1
	if p, ok := rc.Cursor["page"].(float64); ok && p > 1 {
		startPage = int(p)
	}
	maxPulses := rc.CfgInt("max_pulses_per_run", 1000)
	maxIndicatorsPerPulse := rc.CfgInt("max_indicators_per_pulse", 2000)
	delay := time.Duration(rc.CfgFloat("request_delay_ms", 300)) * time.Millisecond

	stats := map[string]any{
		"pulses":       0,
		"indicators":   0,
		"skipped":      0,
		"actors":       0,
		"malware":      0,
		"attack_links": 0,
	}
	newCursor := map[string]any{"modified_since": modifiedSince}
	var newestModified string

	ing := &batchIngester{rc: rc, stats: stats}

	// --- targeted-countries metadata refresh (list-only, no indicator calls):
	// pulses ingested before geo attribution lack x_tip_targeted_countries.
	if last, ok := rc.Cursor["meta_refreshed_at"].(string); !ok || isOlderThan24h(last) {
		patched, err := c.refreshPulseMetadata(ctx, rc, headers, delay)
		if err != nil {
			rc.Log.Warn("otx: targeted-country metadata refresh incomplete", "err", err)
		} else {
			newCursor["meta_refreshed_at"] = stix.FormatTime(time.Now())
			stats["metadata_refreshed"] = patched
			_ = rc.Store.SaveFeedCursor(ctx, connectors.FeedOTX, newCursor)
		}
	}

	page := startPage
	capped := false
	for {
		if ctx.Err() != nil {
			return connectors.Result{Stats: stats, Cursor: newCursor}, ctx.Err()
		}
		pulsesDone, _ := stats["pulses"].(int)
		if pulsesDone >= maxPulses {
			capped = true
			rc.Log.Info("otx: reached max_pulses_per_run, resuming next run", "cap", maxPulses, "resume_page", page)
			break
		}

		q := url.Values{}
		q.Set("page", fmt.Sprintf("%d", page))
		q.Set("limit", "50")
		if modifiedSince != "" {
			q.Set("modified_since", modifiedSince)
		}
		listURL := apiBase + "/pulses/subscribed?" + q.Encode()

		_, body, err := rc.DoGet(ctx, listURL, headers)
		if err != nil {
			return connectors.Result{Stats: stats, Cursor: newCursor}, fmt.Errorf("otx: list pulses page %d: %w", page, err)
		}
		var list pulseList
		if err := json.Unmarshal(body, &list); err != nil {
			return connectors.Result{Stats: stats, Cursor: newCursor}, fmt.Errorf("otx: parse pulse list page %d: %w", page, err)
		}
		if len(list.Results) == 0 {
			break
		}

		for _, p := range list.Results {
			if p.ID == "" || p.Name == "" {
				continue
			}
			if err := c.ingestPulse(ctx, rc, ing, headers, p, maxIndicatorsPerPulse); err != nil {
				return connectors.Result{Stats: stats, Cursor: newCursor}, fmt.Errorf("otx: pulse %s (%s): %w", p.ID, p.Name, err)
			}
			connectors.BumpInt(stats, "pulses", 1)
			if t := latestTime(newestModified, p.Modified); !t.IsZero() {
				newestModified = stix.FormatTime(t)
			}

			select {
			case <-ctx.Done():
				return connectors.Result{Stats: stats, Cursor: newCursor}, ctx.Err()
			case <-time.After(delay):
			}
		}

		page++
		if list.Next == "" {
			break
		}
	}

	// Persist the cursor only after a clean run. When the pulse cap was hit,
	// keep the page position so the next run resumes where this one stopped
	// instead of silently skipping the remaining pulses.
	if capped {
		newCursor["page"] = page
	} else {
		if modifiedSince == "" {
			// Backfill just completed: the final pages hold the OLDEST pulses,
			// so the newest-seen timestamp would rewind the cursor — use now.
			newCursor["modified_since"] = stix.FormatTime(time.Now())
		} else if newestModified != "" {
			newCursor["modified_since"] = newestModified
		}
		delete(newCursor, "page")
	}
	if err := rc.Store.SaveFeedCursor(ctx, connectors.FeedOTX, newCursor); err != nil {
		return connectors.Result{Stats: stats, Cursor: newCursor}, err
	}
	if err := ing.flush(ctx); err != nil {
		return connectors.Result{Stats: stats, Cursor: newCursor}, err
	}

	// Attribute attack origins: resolve IP indicators that have no country
	// yet (bounded per run so long backfills spread the work).
	if rc.GeoIP != nil {
		resolved, err := rc.Store.BackfillIndicatorGeo(ctx, rc.GeoIP, 25000)
		if err != nil {
			rc.Log.Warn("otx: geo resolution incomplete", "err", err)
		}
		stats["geo_resolved"] = resolved
	}

	rc.Events.PublishData("indicators.new", map[string]any{
		"feed": "otx", "indicators": stats["indicators"], "pulses": stats["pulses"],
	})

	rc.Log.Info("otx: sync complete", "pulses", stats["pulses"], "indicators", stats["indicators"],
		"actors", stats["actors"], "malware", stats["malware"], "attack_links", stats["attack_links"])
	return connectors.Result{Stats: stats, Cursor: newCursor}, nil
}

// ingestPulse normalizes one OTX pulse into STIX objects.
func (c *Connector) ingestPulse(ctx context.Context, rc *connectors.RunContext, ing *batchIngester,
	headers map[string]string, p pulse, maxIndicators int) error {

	pulseCreated := parseOrNow(p.Created)
	pulseModified := parseOrNow(p.Modified)
	tlp := stix.NormalizeTLP(p.TLP)

	// --- fetch indicators ---
	indicatorObjs := []stix.Object{}
	indicatorIDs := []string{}
	offset := 0
	const pageSize = 50
	for {
		if len(indicatorObjs) >= maxIndicators {
			break
		}
		q := url.Values{}
		q.Set("limit", fmt.Sprintf("%d", pageSize))
		q.Set("offset", fmt.Sprintf("%d", offset))
		q.Set("types", indicatorTypesFilter)
		url := fmt.Sprintf("%s/pulses/%s/indicators?%s", apiBase, p.ID, q.Encode())

		_, body, err := rc.DoGet(ctx, url, headers)
		if err != nil {
			return fmt.Errorf("indicators page %d: %w", offset, err)
		}
		var ip indicatorPage
		if err := json.Unmarshal(body, &ip); err != nil {
			return fmt.Errorf("parse indicators page %d: %w", offset, err)
		}
		if len(ip.Results) == 0 {
			break
		}
		for _, ai := range ip.Results {
			iocType, ok := stix.NormalizeOTXType(ai.Type)
			if !ok {
				continue
			}
			value := strings.TrimSpace(ai.Indicator)
			if value == "" {
				continue
			}
			pattern := stix.BuildPattern(iocType, value)
			if pattern == "" {
				continue
			}
			id := stix.DeterministicID(stix.TypeIndicator,
				"otx:indicator:"+p.ID+":"+iocType+":"+strings.ToLower(value))
			indCreated := parseOrNow(p.Created)
			if t, err := stix.ParseTime(ai.Created); err == nil {
				indCreated = t
			}
			obj := stix.NewObject(stix.TypeIndicator, id, indCreated, pulseModified)
			obj["pattern"] = pattern
			obj["pattern_type"] = "stix"
			obj["indicator_types"] = []any{"malicious-activity"}
			obj["valid_from"] = stix.FormatTime(indCreated)
			obj["name"] = orDefault(nonEmpty(ai.Title, ai.Indicator), value)
			desc := nonEmpty(ai.Description, ai.Content)
			if desc != "" {
				obj["description"] = fmt.Sprintf("[%s pulse] %s", p.Name, desc)
			} else {
				obj["description"] = fmt.Sprintf("Indicator from AlienVault OTX pulse %q", p.Name)
			}
			obj["labels"] = append(toAnySlice(p.Tags), "otx:pulse:"+p.ID)
			obj.SetTLP(tlp)
			// Attack-origin attribution for the map view.
			if rc.GeoIP != nil && (iocType == stix.IOCIPv4 || iocType == stix.IOCIPv6) {
				if cc := rc.GeoIP.CountryCode(value); cc != "" {
					obj["x_tip_country"] = cc
				}
			}
			indicatorObjs = append(indicatorObjs, obj)
			indicatorIDs = append(indicatorIDs, id)
		}
		offset += pageSize
		if offset >= ip.Count {
			break
		}
	}
	// Queue the indicator SDOs for upsert (relationships reference their IDs).
	for _, obj := range indicatorObjs {
		ing.add(obj)
	}
	connectors.BumpInt(ing.stats, "indicators", len(indicatorObjs))

	// --- adversary -> threat-actor ---
	var actorID string
	if name := strings.TrimSpace(p.Adversary); name != "" {
		actorID = stix.DeterministicID(stix.TypeThreatActor, "otx:threat-actor:"+strings.ToLower(name))
		actor := stix.NewObject(stix.TypeThreatActor, actorID, pulseCreated, pulseModified)
		actor["name"] = name
		actor["description"] = fmt.Sprintf("Threat actor tracked by AlienVault OTX (pulses: %q).", p.Name)
		actor["labels"] = []any{"otx"}
		actor.SetTLP(tlp)
		ing.add(actor)
		connectors.BumpInt(ing.stats, "actors", 1)
	}

	// --- malware families -> malware SDOs ---
	var malwareIDs []string
	for _, name := range rawNameList(p.MalwareFamilies) {
		if strings.TrimSpace(name) == "" {
			continue
		}
		mid := stix.DeterministicID(stix.TypeMalware, "otx:malware:"+strings.ToLower(name))
		malwareIDs = append(malwareIDs, mid)
		mal := stix.NewObject(stix.TypeMalware, mid, pulseCreated, pulseModified)
		mal["name"] = name
		mal["is_family"] = true
		mal["malware_types"] = []any{"unknown"}
		mal["description"] = fmt.Sprintf("Malware family tracked by AlienVault OTX (pulse: %q).", p.Name)
		mal["labels"] = []any{"otx"}
		mal.SetTLP(tlp)
		ing.add(mal)
		connectors.BumpInt(ing.stats, "malware", 1)
	}

	// --- ATT&CK technique cross-links ---
	attackLinks := 0
	attackSeen := 0
	attackUnresolved := 0
	for _, attackID := range rawNameList(p.AttackIDs) {
		attackID = strings.TrimSpace(attackID)
		if attackID == "" {
			continue
		}
		attackSeen++
		apStixID, err := rc.Store.AttackPatternIDByExternalID(ctx, attackID)
		if err != nil {
			return fmt.Errorf("lookup attack pattern %s: %w", attackID, err)
		}
		if apStixID == "" {
			attackUnresolved++
			continue
		}
		if actorID != "" {
			ing.add(stix.NewRelationship("uses", actorID, apStixID, pulseModified))
			attackLinks++
		}
		for _, indID := range indicatorIDs {
			ing.add(stix.NewRelationship("indicates", indID, apStixID, pulseModified))
			attackLinks++
		}
	}
	if attackUnresolved > 0 {
		// Only warn on genuine lookup failures — pulses whose indicators are
		// all of non-IoC types (e.g. CVE entries) legitimately link nothing.
		rc.Log.Warn("otx: ATT&CK ids did not resolve to techniques",
			"pulse", p.ID, "unresolved", attackUnresolved)
	}

	// --- indicator indicates actor/malware relationships ---
	for _, indID := range indicatorIDs {
		if actorID != "" {
			ing.add(stix.NewRelationship("indicates", indID, actorID, pulseModified))
		}
		for _, mid := range malwareIDs {
			ing.add(stix.NewRelationship("indicates", indID, mid, pulseModified))
		}
	}

	// --- pulse -> report SDO ---
	reportID := stix.DeterministicID("report", "otx:report:"+p.ID)
	report := stix.NewObject("report", reportID, pulseCreated, pulseModified)
	report["name"] = p.Name
	report["description"] = nonEmpty(p.Description, fmt.Sprintf("AlienVault OTX pulse by %s.", p.AuthorName))
	report["report_types"] = []any{"threat-report"}
	report["published"] = stix.FormatTime(pulseCreated)
	refs := make([]any, 0, len(indicatorIDs)+len(malwareIDs)+1)
	for _, id := range indicatorIDs {
		refs = append(refs, id)
	}
	for _, mid := range malwareIDs {
		refs = append(refs, mid)
	}
	if actorID != "" {
		refs = append(refs, actorID)
	}
	report["object_refs"] = refs
	report["labels"] = append(toAnySlice(p.Tags), toAnySlice(p.Industries)...)
	// Targeted countries as ISO-3166 alpha-2 codes for the geo view.
	if codes := countryCodes(p.TargetedCountries); len(codes) > 0 {
		report["x_tip_targeted_countries"] = toAnySlice(codes)
	}
	report.SetTLP(tlp)
	ing.add(report)

	return ing.flushIfBig(ctx)
}

// countryCodes maps OTX targeted-country names to ISO-3166 alpha-2 codes.
func countryCodes(names []string) []string {
	out := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, n := range names {
		code := geoip.NameToISO2(n)
		if code == "" || seen[code] {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	return out
}

// refreshPulseMetadata walks the full subscribed-pulse list (list endpoint
// only — no per-pulse indicator calls) and patches targeted-country codes
// onto the already-ingested report objects. ~191 pages for ~9.5k pulses.
func (c *Connector) refreshPulseMetadata(ctx context.Context, rc *connectors.RunContext,
	headers map[string]string, delay time.Duration) (int, error) {

	patched := 0
	page := 1
	for {
		if ctx.Err() != nil {
			return patched, ctx.Err()
		}
		q := url.Values{}
		q.Set("page", fmt.Sprintf("%d", page))
		q.Set("limit", "50")
		_, body, err := rc.DoGet(ctx, apiBase+"/pulses/subscribed?"+q.Encode(), headers)
		if err != nil {
			return patched, err
		}
		var list pulseList
		if err := json.Unmarshal(body, &list); err != nil {
			return patched, err
		}
		if len(list.Results) == 0 {
			break
		}
		for _, p := range list.Results {
			if p.ID == "" || len(p.TargetedCountries) == 0 {
				continue
			}
			codes := countryCodes(p.TargetedCountries)
			if len(codes) == 0 {
				continue
			}
			reportID := stix.DeterministicID("report", "otx:report:"+p.ID)
			if err := rc.Store.PatchReportTargetedCountries(ctx, reportID, codes); err != nil {
				return patched, err
			}
			patched++
		}
		if list.Next == "" {
			break
		}
		page++
		select {
		case <-ctx.Done():
			return patched, ctx.Err()
		case <-time.After(delay):
		}
	}
	return patched, nil
}

func isOlderThan24h(iso string) bool {
	t, err := stix.ParseTime(iso)
	if err != nil {
		return true
	}
	return time.Since(t) > 24*time.Hour
}

// ---------------------------------------------------------------------------
// batch ingester: accumulates objects and flushes them to the store in chunks
// ---------------------------------------------------------------------------

type batchIngester struct {
	rc    *connectors.RunContext
	stats map[string]any
	objs  []stix.Object
}

const batchSize = 1000

func (b *batchIngester) add(o stix.Object) {
	b.objs = append(b.objs, o)
}

func (b *batchIngester) flushIfBig(ctx context.Context) error {
	if len(b.objs) < batchSize {
		return nil
	}
	return b.flush(ctx)
}

func (b *batchIngester) flush(ctx context.Context) error {
	if len(b.objs) == 0 {
		return nil
	}
	if _, err := b.rc.Store.UpsertStixObjects(ctx, b.objs, connectors.FeedOTX); err != nil {
		return err
	}
	b.objs = b.objs[:0]
	return nil
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// rawNameList extracts names from a JSON field that may be an array of
// strings, an array of objects with "name" (or "id") keys, or a bare string
// (OTX is inconsistent across pulses and endpoints).
func rawNameList(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var asStrings []string
	if err := json.Unmarshal(raw, &asStrings); err == nil {
		return asStrings
	}
	var asObjects []map[string]any
	if err := json.Unmarshal(raw, &asObjects); err == nil {
		out := make([]string, 0, len(asObjects))
		for _, m := range asObjects {
			if n, ok := m["name"].(string); ok && n != "" {
				out = append(out, n)
			} else if n, ok := m["id"].(string); ok && n != "" {
				out = append(out, n)
			}
		}
		return out
	}
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil && asString != "" {
		return []string{asString}
	}
	return nil
}

func latestTime(a, b string) time.Time {
	if a == "" {
		return parseOrNow(b)
	}
	ta, _ := stix.ParseTime(a)
	tb, _ := stix.ParseTime(b)
	if tb.After(ta) {
		return tb
	}
	return ta
}

func parseOrNow(s string) time.Time {
	if s == "" {
		return time.Now().UTC()
	}
	if t, err := stix.ParseTime(s); err == nil {
		return t
	}
	return time.Now().UTC()
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func toAnySlice(ss []string) []any {
	out := make([]any, 0, len(ss))
	for _, s := range ss {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
