-- One-time backfill: indicators whose STIX objects were stored but whose
-- typed rows were skipped because the old pattern parser stopped at the
-- first ']' inside URL values (e.g. q=kt[REDACTED_BASE64_STRING]==).

INSERT INTO indicators (
    stix_id, ioc_type, value, pattern_type, pattern, name, description,
    indicator_types, labels, tlp, valid_from, kill_chain_phases, source_feed, modified
)
SELECT
    s.id,
    'url',
    substring(s.data->>'pattern' from '''([^'']*)'''),
    'stix',
    s.data->>'pattern',
    COALESCE(s.data->>'name', ''),
    COALESCE(s.data->>'description', ''),
    COALESCE(ARRAY(SELECT jsonb_array_elements_text(s.data->'indicator_types')), '{}'),
    COALESCE(ARRAY(SELECT jsonb_array_elements_text(s.data->'labels')), '{}'),
    COALESCE(NULLIF(s.data->>'tlp', ''), 'amber'),
    NULLIF(s.data->>'valid_from', '')::timestamptz,
    '{}',
    'otx',
    s.modified
FROM stix_objects s
WHERE s.type = 'indicator'
  AND s.data->>'pattern' LIKE '[url:%'
  AND NOT EXISTS (SELECT 1 FROM indicators i WHERE i.stix_id = s.id)
ON CONFLICT (stix_id) DO NOTHING;
