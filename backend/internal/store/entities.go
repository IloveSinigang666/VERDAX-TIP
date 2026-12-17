package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Threat actors
// ---------------------------------------------------------------------------

// ActorRow is a listed threat actor (STIX threat-actor or ATT&CK intrusion-set).
type ActorRow struct {
	StixID      string    `json:"stix_id"`
	StixType    string    `json:"stix_type"`
	Name        string    `json:"name"`
	Aliases     []string  `json:"aliases"`
	Description string    `json:"description,omitempty"`
	ActorTypes  []string  `json:"actor_types"`
	Motivations []string  `json:"motivations"`
	Goals       []string  `json:"goals"`
	SourceFeed  string    `json:"source_feed"`
	Modified    time.Time `json:"modified"`
}

// ListActors returns a page of threat actors and the total count.
func (s *Store) ListActors(ctx context.Context, q string, limit, offset int) ([]ActorRow, int64, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	where := "true"
	args := []any{}
	if q != "" {
		p := "%" + q + "%"
		args = append(args, p)
		where = fmt.Sprintf("(name ILIKE $%d OR array_to_string(aliases, ' ') ILIKE $%d OR description ILIKE $%d)", len(args), len(args), len(args))
	}
	base := "FROM threat_actors WHERE " + where

	var total int64
	if err := s.pool.QueryRow(ctx, "SELECT count(*) "+base, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	sql := `SELECT stix_id, stix_type, name, aliases, COALESCE(description,''), actor_types,
		motivations, goals, source_feed, modified ` + base +
		fmt.Sprintf(" ORDER BY name LIMIT %d OFFSET %d", limit, offset)
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []ActorRow
	for rows.Next() {
		var r ActorRow
		if err := rows.Scan(&r.StixID, &r.StixType, &r.Name, &r.Aliases, &r.Description,
			&r.ActorTypes, &r.Motivations, &r.Goals, &r.SourceFeed, &r.Modified); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// ---------------------------------------------------------------------------
// Malware
// ---------------------------------------------------------------------------

// MalwareRow is a listed malware family/tool.
type MalwareRow struct {
	StixID       string    `json:"stix_id"`
	Name         string    `json:"name"`
	Aliases      []string  `json:"aliases"`
	Description  string    `json:"description,omitempty"`
	IsFamily     bool      `json:"is_family"`
	MalwareTypes []string  `json:"malware_types"`
	Platforms    []string  `json:"platforms"`
	SourceFeed   string    `json:"source_feed"`
	Modified     time.Time `json:"modified"`
}

// ListMalware returns a page of malware and the total count.
func (s *Store) ListMalware(ctx context.Context, q string, limit, offset int) ([]MalwareRow, int64, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	where := "true"
	args := []any{}
	if q != "" {
		p := "%" + q + "%"
		args = append(args, p)
		where = fmt.Sprintf("(name ILIKE $%d OR array_to_string(aliases, ' ') ILIKE $%d OR description ILIKE $%d)", len(args), len(args), len(args))
	}
	base := "FROM malware WHERE " + where

	var total int64
	if err := s.pool.QueryRow(ctx, "SELECT count(*) "+base, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	sql := `SELECT stix_id, name, aliases, COALESCE(description,''), is_family, malware_types,
		platforms, source_feed, modified ` + base +
		fmt.Sprintf(" ORDER BY name LIMIT %d OFFSET %d", limit, offset)
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []MalwareRow
	for rows.Next() {
		var r MalwareRow
		if err := rows.Scan(&r.StixID, &r.Name, &r.Aliases, &r.Description, &r.IsFamily,
			&r.MalwareTypes, &r.Platforms, &r.SourceFeed, &r.Modified); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// ---------------------------------------------------------------------------
// Campaigns
// ---------------------------------------------------------------------------

// CampaignRow is a listed campaign.
type CampaignRow struct {
	StixID      string     `json:"stix_id"`
	Name        string     `json:"name"`
	Aliases     []string   `json:"aliases"`
	Description string     `json:"description,omitempty"`
	FirstSeen   *time.Time `json:"first_seen,omitempty"`
	LastSeen    *time.Time `json:"last_seen,omitempty"`
	SourceFeed  string     `json:"source_feed"`
	Modified    time.Time  `json:"modified"`
}

// ListCampaigns returns a page of campaigns and the total count.
func (s *Store) ListCampaigns(ctx context.Context, q string, limit, offset int) ([]CampaignRow, int64, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	where := "true"
	args := []any{}
	if q != "" {
		p := "%" + q + "%"
		args = append(args, p)
		where = fmt.Sprintf("(name ILIKE $%d OR array_to_string(aliases, ' ') ILIKE $%d OR description ILIKE $%d)", len(args), len(args), len(args))
	}
	base := "FROM campaigns WHERE " + where

	var total int64
	if err := s.pool.QueryRow(ctx, "SELECT count(*) "+base, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	sql := `SELECT stix_id, name, aliases, COALESCE(description,''), first_seen, last_seen,
		source_feed, modified ` + base +
		fmt.Sprintf(" ORDER BY COALESCE(last_seen, first_seen, modified) DESC LIMIT %d OFFSET %d", limit, offset)
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []CampaignRow
	for rows.Next() {
		var r CampaignRow
		if err := rows.Scan(&r.StixID, &r.Name, &r.Aliases, &r.Description, &r.FirstSeen,
			&r.LastSeen, &r.SourceFeed, &r.Modified); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// ---------------------------------------------------------------------------
// ATT&CK techniques
// ---------------------------------------------------------------------------

// TechniqueRow is a listed ATT&CK technique.
type TechniqueRow struct {
	StixID         string    `json:"stix_id"`
	ExternalID     string    `json:"external_id"`
	Name           string    `json:"name"`
	Description    string    `json:"description,omitempty"`
	Tactic         []string  `json:"tactic"`
	Platforms      []string  `json:"platforms"`
	Domains        []string  `json:"domains"`
	IsSubtechnique bool      `json:"is_subtechnique"`
	ParentID       string    `json:"parent_id,omitempty"`
	SubCount       int64     `json:"sub_count"`
	Modified       time.Time `json:"modified"`
}

// ListTechniques returns a page of ATT&CK techniques.
func (s *Store) ListTechniques(ctx context.Context, q, tactic, domain string, limit, offset int) ([]TechniqueRow, int64, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	where := []string{"NOT revoked", "external_id LIKE 'T%'"}
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if q != "" {
		p := "%" + q + "%"
		where = append(where, "(name ILIKE "+arg(p)+" OR external_id ILIKE "+arg(p)+")")
	}
	if tactic != "" {
		where = append(where, "tactic && ARRAY["+arg(strings.ToLower(tactic))+"]")
	}
	if domain != "" {
		where = append(where, "domains && ARRAY["+arg(domain)+"]")
	}
	base := "FROM attack_patterns WHERE " + strings.Join(where, " AND ")

	var total int64
	if err := s.pool.QueryRow(ctx, "SELECT count(*) "+base, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	sql := `SELECT ap.stix_id, COALESCE(ap.external_id,''), ap.name, COALESCE(ap.description,''),
		COALESCE(ap.tactic, '{}'), COALESCE(ap.platforms, '{}'), COALESCE(ap.domains, '{}'),
		ap.is_subtechnique, COALESCE(ap.parent_id,''),
		(SELECT count(*) FROM attack_patterns s WHERE s.parent_id = ap.stix_id),
		ap.modified
		` + base + fmt.Sprintf(" ORDER BY ap.external_id LIMIT %d OFFSET %d", limit, offset)
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []TechniqueRow
	for rows.Next() {
		var r TechniqueRow
		if err := rows.Scan(&r.StixID, &r.ExternalID, &r.Name, &r.Description, &r.Tactic,
			&r.Platforms, &r.Domains, &r.IsSubtechnique, &r.ParentID, &r.SubCount, &r.Modified); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// MatrixTechnique is one cell of the ATT&CK matrix.
type MatrixTechnique struct {
	StixID         string   `json:"stix_id"`
	ExternalID     string   `json:"external_id"`
	Name           string   `json:"name"`
	IsSubtechnique bool     `json:"is_subtechnique"`
	ParentID       string   `json:"parent_id,omitempty"`
}

// MatrixTactic groups techniques under one tactic column.
type MatrixTactic struct {
	Tactic     string            `json:"tactic"`
	Techniques []MatrixTechnique `json:"techniques"`
}

// canonicalTacticOrder is the standard ATT&CK tactic ordering for the matrix.
var canonicalTacticOrder = []string{
	"reconnaissance", "resource-development", "initial-access", "execution",
	"persistence", "privilege-escalation", "defense-evasion", "credential-access",
	"discovery", "lateral-movement", "collection", "command-and-control",
	"exfiltration", "impact",
}

// AttackMatrix returns the tactic → technique grid for a domain.
func (s *Store) AttackMatrix(ctx context.Context, domain string) ([]MatrixTactic, error) {
	args := []any{}
	where := "NOT ap.revoked AND ap.external_id LIKE 'T%'"
	if domain != "" {
		args = append(args, domain)
		where += " AND ap.domains && ARRAY[$1]"
	}
	rows, err := s.pool.Query(ctx, `
		SELECT t.tactic, ap.stix_id, COALESCE(ap.external_id,''), ap.name, ap.is_subtechnique, COALESCE(ap.parent_id,'')
		FROM attack_patterns ap, unnest(COALESCE(ap.tactic, '{}')) AS t(tactic)
		WHERE `+where+` ORDER BY t.tactic, ap.external_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: attack matrix: %w", err)
	}
	defer rows.Close()

	byTactic := map[string][]MatrixTechnique{}
	for rows.Next() {
		var tactic string
		var t MatrixTechnique
		if err := rows.Scan(&tactic, &t.StixID, &t.ExternalID, &t.Name, &t.IsSubtechnique, &t.ParentID); err != nil {
			return nil, err
		}
		byTactic[tactic] = append(byTactic[tactic], t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Collect any tactics not in the canonical order (e.g. ICS-specific).
	seen := map[string]bool{}
	order := make([]string, 0, len(byTactic))
	for _, t := range canonicalTacticOrder {
		if _, ok := byTactic[t]; ok {
			order = append(order, t)
		}
		seen[t] = true
	}
	extra := make([]string, 0)
	for tac := range byTactic {
		if !seen[tac] {
			extra = append(extra, tac)
		}
	}
	sortStrings(extra)
	order = append(order, extra...)

	out := make([]MatrixTactic, 0, len(order))
	for _, tac := range order {
		techniques := byTactic[tac]
		if techniques == nil {
			techniques = []MatrixTechnique{}
		}
		out = append(out, MatrixTactic{Tactic: tac, Techniques: techniques})
	}
	return out, nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ---------------------------------------------------------------------------
// Unified intelligence search
// ---------------------------------------------------------------------------

// SearchHit is one result of the unified search.
type SearchHit struct {
	Type     string `json:"type"` // indicator | threat-actor | malware | campaign | attack-pattern | vulnerability
	ID       string `json:"id"`   // stix_id or cve_id
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
}

// SearchAll queries every entity type for a term, returning grouped results.
func (s *Store) SearchAll(ctx context.Context, q string, perType int) (map[string][]SearchHit, error) {
	if perType <= 0 || perType > 50 {
		perType = 8
	}
	p := "%" + q + "%"
	out := map[string][]SearchHit{}

	// indicators
	indRows, err := s.pool.Query(ctx, `
		SELECT stix_id, value, ioc_type, COALESCE(name,''), source_feed
		FROM indicators WHERE value ILIKE $1 OR name ILIKE $1
		ORDER BY modified DESC LIMIT $2`, p, perType)
	if err != nil {
		return nil, err
	}
	hits := []SearchHit{}
	for indRows.Next() {
		var id, value, iocType, name, src string
		if err := indRows.Scan(&id, &value, &iocType, &name, &src); err != nil {
			indRows.Close()
			return nil, err
		}
		title := value
		if name != "" && name != value {
			title = fmt.Sprintf("%s (%s)", value, name)
		}
		hits = append(hits, SearchHit{Type: "indicator", ID: id, Title: title, Subtitle: iocType + " · " + src})
	}
	indRows.Close()
	if err := indRows.Err(); err != nil {
		return nil, err
	}
	out["indicator"] = hits

	// actors
	actRows, err := s.pool.Query(ctx, `
		SELECT stix_id, name, stix_type, COALESCE(description,'')
		FROM threat_actors WHERE name ILIKE $1 OR array_to_string(aliases, ' ') ILIKE $1
		ORDER BY name LIMIT $2`, p, perType)
	if err != nil {
		return nil, err
	}
	hits = []SearchHit{}
	for actRows.Next() {
		var id, name, stype, desc string
		if err := actRows.Scan(&id, &name, &stype, &desc); err != nil {
			actRows.Close()
			return nil, err
		}
		label := "threat-actor"
		if stype == "intrusion-set" {
			label = "group"
		}
		hits = append(hits, SearchHit{Type: "threat-actor", ID: id, Title: name, Subtitle: label + " · " + truncateStr(desc, 80)})
	}
	actRows.Close()
	if err := actRows.Err(); err != nil {
		return nil, err
	}
	out["threat-actor"] = hits

	// malware
	malRows, err := s.pool.Query(ctx, `
		SELECT stix_id, name, COALESCE(description,'') FROM malware
		WHERE name ILIKE $1 OR array_to_string(aliases, ' ') ILIKE $1
		ORDER BY name LIMIT $2`, p, perType)
	if err != nil {
		return nil, err
	}
	hits = []SearchHit{}
	for malRows.Next() {
		var id, name, desc string
		if err := malRows.Scan(&id, &name, &desc); err != nil {
			malRows.Close()
			return nil, err
		}
		hits = append(hits, SearchHit{Type: "malware", ID: id, Title: name, Subtitle: truncateStr(desc, 80)})
	}
	malRows.Close()
	if err := malRows.Err(); err != nil {
		return nil, err
	}
	out["malware"] = hits

	// campaigns
	campRows, err := s.pool.Query(ctx, `
		SELECT stix_id, name, COALESCE(description,'') FROM campaigns
		WHERE name ILIKE $1 OR array_to_string(aliases, ' ') ILIKE $1
		ORDER BY name LIMIT $2`, p, perType)
	if err != nil {
		return nil, err
	}
	hits = []SearchHit{}
	for campRows.Next() {
		var id, name, desc string
		if err := campRows.Scan(&id, &name, &desc); err != nil {
			campRows.Close()
			return nil, err
		}
		hits = append(hits, SearchHit{Type: "campaign", ID: id, Title: name, Subtitle: truncateStr(desc, 80)})
	}
	campRows.Close()
	if err := campRows.Err(); err != nil {
		return nil, err
	}
	out["campaign"] = hits

	// attack patterns
	apRows, err := s.pool.Query(ctx, `
		SELECT stix_id, COALESCE(external_id,''), name, COALESCE(description,'')
		FROM attack_patterns WHERE (name ILIKE $1 OR external_id ILIKE $1) AND NOT revoked
		ORDER BY external_id LIMIT $2`, p, perType)
	if err != nil {
		return nil, err
	}
	hits = []SearchHit{}
	for apRows.Next() {
		var id, extID, name, desc string
		if err := apRows.Scan(&id, &extID, &name, &desc); err != nil {
			apRows.Close()
			return nil, err
		}
		hits = append(hits, SearchHit{Type: "attack-pattern", ID: id, Title: name, Subtitle: extID})
	}
	apRows.Close()
	if err := apRows.Err(); err != nil {
		return nil, err
	}
	out["attack-pattern"] = hits

	// vulnerabilities
	vulnRows, err := s.pool.Query(ctx, `
		SELECT cve_id, COALESCE(severity,''), COALESCE(description,'') FROM vulnerabilities
		WHERE cve_id ILIKE $1 OR description ILIKE $1
		ORDER BY published DESC NULLS LAST LIMIT $2`, p, perType)
	if err != nil {
		return nil, err
	}
	hits = []SearchHit{}
	for vulnRows.Next() {
		var id, sev, desc string
		if err := vulnRows.Scan(&id, &sev, &desc); err != nil {
			vulnRows.Close()
			return nil, err
		}
		sub := "vulnerability"
		if sev != "" {
			sub = sev
		}
		hits = append(hits, SearchHit{Type: "vulnerability", ID: id, Title: id, Subtitle: sub})
	}
	vulnRows.Close()
	if err := vulnRows.Err(); err != nil {
		return nil, err
	}
	out["vulnerability"] = hits

	return out, nil
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// ---------------------------------------------------------------------------
// Entity detail with relationships
// ---------------------------------------------------------------------------

// RelationRow is one relationship edge of an entity, resolved to names.
type RelationRow struct {
	StixID     string `json:"stix_id"`
	Type       string `json:"relationship_type"`
	Direction  string `json:"direction"` // outgoing | incoming
	OtherID    string `json:"other_id"`
	OtherType  string `json:"other_type"`
	OtherName  string `json:"other_name"`
}

// EntityDetail is a generic entity page payload: raw STIX + resolved relations.
type EntityDetail struct {
	Stix        map[string]any `json:"stix"`
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Relations   []RelationRow  `json:"relations"`
}

// GetEntity returns any STIX object with its relationships resolved to
// entity names — the payload for all entity detail pages.
func (s *Store) GetEntity(ctx context.Context, stixID string) (*EntityDetail, error) {
	obj, err := s.GetStixObject(ctx, stixID)
	if err != nil {
		return nil, err
	}

	detail := &EntityDetail{
		Stix: obj,
		ID:   stixID,
		Type: strOf(obj["type"]),
		Name: strOf(obj["name"]),
	}
	if detail.Name == "" {
		detail.Name = strOf(obj["value"])
	}
	if detail.Name == "" {
		detail.Name = detail.ID
	}
	detail.Description = strOf(obj["description"])

	relRows, err := s.pool.Query(ctx, `
		SELECT r.stix_id, r.relationship_type,
		       CASE WHEN r.source_ref = $1 THEN 'outgoing' ELSE 'incoming' END,
		       CASE WHEN r.source_ref = $1 THEN r.target_ref ELSE r.source_ref END,
		       COALESCE(o.type, ''),
		       COALESCE(o.data->>'name', o.data->>'value', '')
		FROM relationships r
		LEFT JOIN stix_objects o
		  ON o.id = CASE WHEN r.source_ref = $1 THEN r.target_ref ELSE r.source_ref END
		WHERE r.source_ref = $1 OR r.target_ref = $1
		ORDER BY r.relationship_type, 6
		LIMIT 1000`, stixID)
	if err != nil {
		return nil, fmt.Errorf("store: entity relations: %w", err)
	}
	defer relRows.Close()

	detail.Relations = []RelationRow{}
	for relRows.Next() {
		var r RelationRow
		if err := relRows.Scan(&r.StixID, &r.Type, &r.Direction, &r.OtherID, &r.OtherType, &r.OtherName); err != nil {
			return nil, err
		}
		detail.Relations = append(detail.Relations, r)
	}
	if err := relRows.Err(); err != nil {
		return nil, err
	}
	return detail, nil
}

func strOf(v any) string {
	s, _ := v.(string)
	return s
}
