package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tip/backend/internal/stix"
)

// Stats reports how many rows each upsert wrote (inserts + updates).
type Stats map[string]int64

// colDef is one staging/target column.
type colDef struct {
	name string
	typ  string // PostgreSQL type used for the staging table
}

// mergeSpec describes a bulk merge into one table via a TEMP staging table
// with identical column types, so COPY never needs casts.
type mergeSpec struct {
	table    string
	staging  string
	cols     []colDef
	conflict string   // conflict target, e.g. "(id)"
	set      []string // ON CONFLICT DO UPDATE SET clauses
	guardCol string   // version-guard column ("" = no guard)
}

func (m mergeSpec) colNames() []string {
	names := make([]string, len(m.cols))
	for i, c := range m.cols {
		names[i] = c.name
	}
	return names
}

func (m mergeSpec) stagingDDL() string {
	defs := make([]string, len(m.cols))
	for i, c := range m.cols {
		defs[i] = c.name + " " + c.typ
	}
	return fmt.Sprintf("CREATE TEMP TABLE %s (%s) ON COMMIT DROP", m.staging, strings.Join(defs, ", "))
}

// mergeRows stages rows with COPY and merges them into the target table
// inside tx. Rows skipped by the version guard are not counted.
func mergeRows(ctx context.Context, tx pgx.Tx, spec mergeSpec, rows [][]any) (int64, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	if _, err := tx.Exec(ctx, spec.stagingDDL()); err != nil {
		return 0, fmt.Errorf("store: create staging %s: %w", spec.staging, err)
	}

	const chunkSize = 5000
	for start := 0; start < len(rows); start += chunkSize {
		end := start + chunkSize
		if end > len(rows) {
			end = len(rows)
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{spec.staging}, spec.colNames(),
			pgx.CopyFromRows(rows[start:end])); err != nil {
			return 0, fmt.Errorf("store: copy into %s: %w", spec.staging, err)
		}
	}

	setClauses := strings.Join(spec.set, ", ")
	selects := strings.Join(spec.colNames(), ", ")
	cols := strings.Join(spec.colNames(), ", ")
	sql := fmt.Sprintf("INSERT INTO %s (%s) SELECT %s FROM %s ON CONFLICT %s DO UPDATE SET %s",
		spec.table, cols, selects, spec.staging, spec.conflict, setClauses)
	if spec.guardCol != "" {
		sql += fmt.Sprintf(" WHERE %s.%s < EXCLUDED.%s", spec.table, spec.guardCol, spec.guardCol)
	}

	tag, err := tx.Exec(ctx, sql)
	if err != nil {
		return 0, fmt.Errorf("store: merge %s: %w", spec.table, err)
	}
	return tag.RowsAffected(), nil
}

// ---------------------------------------------------------------------------
// Table specs
// ---------------------------------------------------------------------------

var stixObjectSpec = mergeSpec{
	table:   "stix_objects",
	staging: "stg_stix_objects",
	cols: []colDef{
		{"id", "text"}, {"type", "text"}, {"spec_version", "text"},
		{"created", "timestamptz"}, {"modified", "timestamptz"},
		{"data", "jsonb"}, {"source", "text"},
	},
	conflict: "(id)",
	set: []string{
		"type = EXCLUDED.type",
		"spec_version = EXCLUDED.spec_version",
		"created = EXCLUDED.created",
		"data = EXCLUDED.data",
		"source = CASE WHEN stix_objects.source = '' THEN EXCLUDED.source ELSE stix_objects.source END",
		"ingested_at = now()",
	},
	guardCol: "modified",
}

var threatActorSpec = mergeSpec{
	table:   "threat_actors",
	staging: "stg_threat_actors",
	cols: []colDef{
		{"stix_id", "text"}, {"stix_type", "text"}, {"name", "text"},
		{"aliases", "text[]"}, {"description", "text"}, {"actor_types", "text[]"},
		{"motivations", "text[]"}, {"resource_level", "text"}, {"goals", "text[]"},
		{"labels", "text[]"}, {"source_feed", "text"}, {"modified", "timestamptz"},
	},
	conflict: "(stix_id)",
	set: []string{
		"stix_type = EXCLUDED.stix_type", "name = EXCLUDED.name", "aliases = EXCLUDED.aliases",
		"description = EXCLUDED.description", "actor_types = EXCLUDED.actor_types",
		"motivations = EXCLUDED.motivations", "resource_level = EXCLUDED.resource_level",
		"goals = EXCLUDED.goals", "labels = EXCLUDED.labels",
		"source_feed = CASE WHEN threat_actors.source_feed = '' THEN EXCLUDED.source_feed ELSE threat_actors.source_feed END",
	},
	guardCol: "modified",
}

var typedSpecs = map[string]mergeSpec{
	stix.TypeThreatActor:  threatActorSpec,
	stix.TypeIntrusionSet: threatActorSpec,
	stix.TypeIndicator: {
		table:   "indicators",
		staging: "stg_indicators",
		cols: []colDef{
			{"stix_id", "text"}, {"ioc_type", "text"}, {"value", "text"},
			{"pattern_type", "text"}, {"pattern", "text"}, {"name", "text"},
			{"description", "text"}, {"indicator_types", "text[]"}, {"labels", "text[]"},
			{"tlp", "text"}, {"confidence", "int"}, {"valid_from", "timestamptz"},
			{"valid_until", "timestamptz"}, {"kill_chain_phases", "text[]"},
			{"country_code", "text"},
			{"source_feed", "text"}, {"modified", "timestamptz"},
		},
		conflict: "(stix_id)",
		set: []string{
			"ioc_type = EXCLUDED.ioc_type", "value = EXCLUDED.value",
			"pattern_type = EXCLUDED.pattern_type", "pattern = EXCLUDED.pattern",
			"name = EXCLUDED.name", "description = EXCLUDED.description",
			"indicator_types = EXCLUDED.indicator_types", "labels = EXCLUDED.labels",
			"tlp = EXCLUDED.tlp", "confidence = EXCLUDED.confidence",
			"valid_from = EXCLUDED.valid_from", "valid_until = EXCLUDED.valid_until",
			"kill_chain_phases = EXCLUDED.kill_chain_phases",
			"country_code = COALESCE(EXCLUDED.country_code, indicators.country_code)",
			"source_feed = CASE WHEN indicators.source_feed = '' THEN EXCLUDED.source_feed ELSE indicators.source_feed END",
		},
		guardCol: "modified",
	},
	stix.TypeMalware: {
		table:   "malware",
		staging: "stg_malware",
		cols: []colDef{
			{"stix_id", "text"}, {"name", "text"}, {"aliases", "text[]"},
			{"description", "text"}, {"is_family", "boolean"}, {"malware_types", "text[]"},
			{"platforms", "text[]"}, {"capabilities", "text[]"}, {"labels", "text[]"},
			{"source_feed", "text"}, {"modified", "timestamptz"},
		},
		conflict: "(stix_id)",
		set: []string{
			"name = EXCLUDED.name", "aliases = EXCLUDED.aliases", "description = EXCLUDED.description",
			"is_family = EXCLUDED.is_family", "malware_types = EXCLUDED.malware_types",
			"platforms = EXCLUDED.platforms", "capabilities = EXCLUDED.capabilities",
			"labels = EXCLUDED.labels",
			"source_feed = CASE WHEN malware.source_feed = '' THEN EXCLUDED.source_feed ELSE malware.source_feed END",
		},
		guardCol: "modified",
	},
	stix.TypeCampaign: {
		table:   "campaigns",
		staging: "stg_campaigns",
		cols: []colDef{
			{"stix_id", "text"}, {"name", "text"}, {"aliases", "text[]"},
			{"description", "text"}, {"first_seen", "timestamptz"}, {"last_seen", "timestamptz"},
			{"objective", "text"}, {"labels", "text[]"}, {"source_feed", "text"},
			{"modified", "timestamptz"},
		},
		conflict: "(stix_id)",
		set: []string{
			"name = EXCLUDED.name", "aliases = EXCLUDED.aliases", "description = EXCLUDED.description",
			"first_seen = EXCLUDED.first_seen", "last_seen = EXCLUDED.last_seen",
			"objective = EXCLUDED.objective", "labels = EXCLUDED.labels",
			"source_feed = CASE WHEN campaigns.source_feed = '' THEN EXCLUDED.source_feed ELSE campaigns.source_feed END",
		},
		guardCol: "modified",
	},
	stix.TypeAttackPattern: {
		table:   "attack_patterns",
		staging: "stg_attack_patterns",
		cols: []colDef{
			{"stix_id", "text"}, {"name", "text"}, {"description", "text"},
			{"external_id", "text"}, {"tactic", "text[]"}, {"platforms", "text[]"},
			{"detection", "text"}, {"domains", "text[]"}, {"is_subtechnique", "boolean"},
			{"parent_id", "text"}, {"revoked", "boolean"}, {"labels", "text[]"},
			{"source_feed", "text"}, {"modified", "timestamptz"},
		},
		conflict: "(stix_id)",
		set: []string{
			"name = EXCLUDED.name", "description = EXCLUDED.description",
			"external_id = EXCLUDED.external_id", "tactic = EXCLUDED.tactic",
			"platforms = EXCLUDED.platforms", "detection = EXCLUDED.detection",
			"domains = EXCLUDED.domains", "is_subtechnique = EXCLUDED.is_subtechnique",
			"parent_id = EXCLUDED.parent_id", "revoked = EXCLUDED.revoked", "labels = EXCLUDED.labels",
			"source_feed = CASE WHEN attack_patterns.source_feed = '' THEN EXCLUDED.source_feed ELSE attack_patterns.source_feed END",
		},
		guardCol: "modified",
	},
	stix.TypeRelationship: {
		table:   "relationships",
		staging: "stg_relationships",
		cols: []colDef{
			{"stix_id", "text"}, {"relationship_type", "text"}, {"source_ref", "text"},
			{"target_ref", "text"}, {"source_type", "text"}, {"target_type", "text"},
			{"description", "text"}, {"source_feed", "text"}, {"modified", "timestamptz"},
		},
		conflict: "(stix_id)",
		set: []string{
			"relationship_type = EXCLUDED.relationship_type", "source_ref = EXCLUDED.source_ref",
			"target_ref = EXCLUDED.target_ref", "source_type = EXCLUDED.source_type",
			"target_type = EXCLUDED.target_type", "description = EXCLUDED.description",
			"source_feed = CASE WHEN relationships.source_feed = '' THEN EXCLUDED.source_feed ELSE relationships.source_feed END",
		},
		guardCol: "modified",
	},
}

// UpsertStixObjects persists STIX objects: the full-fidelity JSONB row plus
// a typed projection row when the object type has one. Older versions of an
// object (by modified timestamp) never overwrite newer ones.
func (s *Store) UpsertStixObjects(ctx context.Context, objs []stix.Object, source string) (Stats, error) {
	stats := Stats{"stix_objects": 0}

	stixRows := make([][]any, 0, len(objs))
	typedRows := map[string][][]any{}
	skipped := int64(0)
	deduped := int64(0)

	// Deduplicate by STIX ID within the batch: sources like OTX can emit the
	// same object twice (duplicate pulse indicators), and a single
	// INSERT ... ON CONFLICT statement may not touch the same row twice.
	byID := make(map[string]stix.Object, len(objs))
	order := make([]string, 0, len(objs))
	for _, obj := range objs {
		if err := stix.Validate(obj); err != nil {
			skipped++
			continue
		}
		created := obj.Created()
		if created.IsZero() {
			skipped++
			continue
		}
		id := obj.ID()
		if prev, ok := byID[id]; ok {
			if obj.Modified().After(prev.Modified()) {
				byID[id] = obj
			}
			deduped++
			continue
		}
		byID[id] = obj
		order = append(order, id)
	}

	for _, id := range order {
		obj := byID[id]
		modified := obj.Modified()
		if modified.IsZero() {
			modified = obj.Created()
		}
		data, err := json.Marshal(map[string]any(obj))
		if err != nil {
			skipped++
			continue
		}
		stixRows = append(stixRows, []any{
			obj.ID(), obj.Type(), obj.SpecVersion(), obj.Created(), modified,
			data, source,
		})

		if _, ok := typedSpecs[obj.Type()]; ok {
			row, err := typedRow(obj, source, modified)
			if err != nil {
				s.log.Warn("store: skip typed row", "id", obj.ID(), "err", err)
				continue
			}
			typedRows[obj.Type()] = append(typedRows[obj.Type()], row)
		}
	}
	if skipped > 0 {
		stats["skipped"] = skipped
	}
	if deduped > 0 {
		stats["deduplicated"] = deduped
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return stats, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	n, err := mergeRows(ctx, tx, stixObjectSpec, stixRows)
	if err != nil {
		return stats, err
	}
	stats["stix_objects"] = n

	flush := func(stype string) error {
		rows := typedRows[stype]
		if len(rows) == 0 {
			return nil
		}
		c, err := mergeRows(ctx, tx, typedSpecs[stype], rows)
		if err != nil {
			return err
		}
		stats[typedSpecs[stype].table] = c
		return nil
	}

	for _, stype := range []string{
		stix.TypeIndicator, stix.TypeThreatActor, stix.TypeIntrusionSet,
		stix.TypeMalware, stix.TypeCampaign, stix.TypeAttackPattern, stix.TypeRelationship,
	} {
		if err := flush(stype); err != nil {
			return stats, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return stats, err
	}
	return stats, nil
}

// typedRow builds a staging row for a typed table from a STIX object.
// Values use native Go types matching the staging column types.
func typedRow(obj stix.Object, source string, modified time.Time) ([]any, error) {
	switch obj.Type() {
	case stix.TypeIndicator:
		iocType, value, ok := stix.ParsePattern(obj.Pattern())
		if !ok {
			return nil, fmt.Errorf("cannot derive ioc type/value from pattern %q", obj.Pattern())
		}
		tlp := obj.TLP()
		if tlp == "" {
			tlp = stix.TLPAmber
		}
		return []any{
			obj.ID(), iocType, value,
			orDefault(obj.PatternType(), "stix"), obj.Pattern(), obj.Name(), obj.Description(),
			nz(obj.IndicatorTypes()), nz(obj.Labels()), tlp,
			nullableInt(obj.Confidence()), tsPtr(obj.ValidFrom()), tsPtr(obj.ValidUntil()),
			nz(obj.KillChainPhases()), nullableStr(anyToString(obj["x_tip_country"])), source, modified,
		}, nil

	case stix.TypeThreatActor, stix.TypeIntrusionSet:
		return []any{
			obj.ID(), obj.Type(), obj.Name(), nz(obj.Aliases()), obj.Description(),
			nz(obj.ActorTypes()), nz(obj.Motivations()), obj.ResourceLevel(),
			nz(obj.Goals()), nz(obj.Labels()), source, modified,
		}, nil

	case stix.TypeMalware:
		return []any{
			obj.ID(), obj.Name(), nz(obj.Aliases()), obj.Description(), obj.IsFamily(),
			nz(obj.MalwareTypes()), nz(obj.Platforms()), nz(obj.Capabilities()),
			nz(obj.Labels()), source, modified,
		}, nil

	case stix.TypeCampaign:
		return []any{
			obj.ID(), obj.Name(), nz(obj.Aliases()), obj.Description(),
			tsPtr(obj.FirstSeen()), tsPtr(obj.LastSeen()), obj.Objective(),
			nz(obj.Labels()), source, modified,
		}, nil

	case stix.TypeRelationship:
		return []any{
			obj.ID(), obj.RelationshipType(), obj.SourceRef(), obj.TargetRef(),
			stix.RefType(obj.SourceRef()), stix.RefType(obj.TargetRef()),
			obj.Description(), source, modified,
		}, nil

	case stix.TypeAttackPattern:
		extID := obj.ExternalID("capec")
		if mitre := obj.ExternalID("mitre-attack"); mitre != "" {
			extID = mitre
		}
		// STIX 2.0 used "x_mitre_is_sub-technique"; 2.1 uses "x_mitre_is_subtechnique".
		isSub, _ := obj["x_mitre_is_subtechnique"].(bool)
		if !isSub {
			isSub, _ = obj["x_mitre_is_sub-technique"].(bool)
		}
		deprecated, _ := obj["x_mitre_deprecated"].(bool)
		parentID, _ := obj["x_tip_parent_id"].(string)
		return []any{
			obj.ID(), obj.Name(), obj.Description(), extID,
			nz(obj.KillChainPhases()), nz(obj.Platforms()), obj.Detection(),
			nz(obj.XMitreDomains()), isSub, nullableStr(parentID), obj.Revoked() || deprecated,
			nz(obj.Labels()), source, modified,
		}, nil

	default:
		return nil, fmt.Errorf("no typed table for %s", obj.Type())
	}
}

// nz converts nil slices to empty slices so NOT NULL text[] columns never
// receive a NULL.
func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

func tsPtr(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return &t
}

func nullableInt(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func nullableStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func anyToString(v any) string {
	s, _ := v.(string)
	return s
}
