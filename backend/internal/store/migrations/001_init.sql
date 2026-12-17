-- Threat Intelligence Platform - initial schema
-- Core principle: every piece of intelligence is stored as a STIX 2.1 object
-- in stix_objects (JSONB, full fidelity), with typed tables providing fast,
-- queryable projections for the API and UI.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ---------------------------------------------------------------------------
-- Generic STIX 2.1 object store
-- ---------------------------------------------------------------------------
CREATE TABLE stix_objects (
    id           TEXT PRIMARY KEY,             -- STIX ID, e.g. "indicator--<uuid>"
    type         TEXT NOT NULL,                -- STIX type
    spec_version TEXT NOT NULL DEFAULT '2.1',
    created      TIMESTAMPTZ NOT NULL,
    modified     TIMESTAMPTZ NOT NULL,
    data         JSONB NOT NULL,               -- full STIX object, spec-compliant
    source       TEXT NOT NULL DEFAULT '',     -- feed id that first provided it
    ingested_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_stix_objects_type     ON stix_objects (type);
CREATE INDEX idx_stix_objects_modified ON stix_objects (modified DESC);
CREATE INDEX idx_stix_objects_data_gin ON stix_objects USING gin (data jsonb_path_ops);

-- ---------------------------------------------------------------------------
-- Indicators of Compromise
-- ---------------------------------------------------------------------------
CREATE TABLE indicators (
    stix_id       TEXT PRIMARY KEY REFERENCES stix_objects (id) ON DELETE CASCADE,
    ioc_type      TEXT NOT NULL,               -- ipv4 | ipv6 | domain | hostname | url | sha256 | sha1 | md5 | email | filename | filepath | other
    value         TEXT NOT NULL,               -- normalized indicator value
    pattern_type  TEXT NOT NULL DEFAULT 'stix',
    pattern       TEXT,
    name          TEXT,
    description   TEXT,
    indicator_types TEXT[] NOT NULL DEFAULT '{}',
    labels        TEXT[] NOT NULL DEFAULT '{}',
    tlp           TEXT NOT NULL DEFAULT 'amber',   -- clear | green | amber | red
    confidence    INT CHECK (confidence BETWEEN 0 AND 100),
    valid_from    TIMESTAMPTZ,
    valid_until   TIMESTAMPTZ,
    kill_chain_phases TEXT[] NOT NULL DEFAULT '{}',
    source_feed   TEXT NOT NULL DEFAULT '',
    modified      TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_indicators_ioc_type  ON indicators (ioc_type);
CREATE INDEX idx_indicators_source    ON indicators (source_feed);
CREATE INDEX idx_indicators_value_trgm ON indicators USING gin (value gin_trgm_ops);
CREATE INDEX idx_indicators_valid_from ON indicators (valid_from DESC);

-- ---------------------------------------------------------------------------
-- Threat actors (STIX threat-actor + ATT&CK intrusion-set)
-- ---------------------------------------------------------------------------
CREATE TABLE threat_actors (
    stix_id       TEXT PRIMARY KEY REFERENCES stix_objects (id) ON DELETE CASCADE,
    stix_type     TEXT NOT NULL DEFAULT 'threat-actor',  -- threat-actor | intrusion-set
    name          TEXT NOT NULL,
    aliases       TEXT[] NOT NULL DEFAULT '{}',
    description   TEXT,
    actor_types   TEXT[] NOT NULL DEFAULT '{}',  -- e.g. crime, nation-state
    country       TEXT,
    motivations   TEXT[] NOT NULL DEFAULT '{}',
    sophistication TEXT,
    resource_level TEXT,
    goals         TEXT[] NOT NULL DEFAULT '{}',
    labels        TEXT[] NOT NULL DEFAULT '{}',
    source_feed   TEXT NOT NULL DEFAULT '',
    modified      TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_threat_actors_name_trgm    ON threat_actors USING gin (name gin_trgm_ops);
CREATE INDEX idx_threat_actors_aliases_arr  ON threat_actors USING gin (aliases array_ops);

-- ---------------------------------------------------------------------------
-- Malware families
-- ---------------------------------------------------------------------------
CREATE TABLE malware (
    stix_id       TEXT PRIMARY KEY REFERENCES stix_objects (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    aliases       TEXT[] NOT NULL DEFAULT '{}',
    description   TEXT,
    is_family     BOOLEAN NOT NULL DEFAULT false,
    malware_types TEXT[] NOT NULL DEFAULT '{}',  -- e.g. ransomware, backdoor
    platforms     TEXT[] NOT NULL DEFAULT '{}',
    capabilities  TEXT[] NOT NULL DEFAULT '{}',
    labels        TEXT[] NOT NULL DEFAULT '{}',
    source_feed   TEXT NOT NULL DEFAULT '',
    modified      TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_malware_name_trgm ON malware USING gin (name gin_trgm_ops);

-- ---------------------------------------------------------------------------
-- Campaigns
-- ---------------------------------------------------------------------------
CREATE TABLE campaigns (
    stix_id       TEXT PRIMARY KEY REFERENCES stix_objects (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    aliases       TEXT[] NOT NULL DEFAULT '{}',
    description   TEXT,
    first_seen    TIMESTAMPTZ,
    last_seen     TIMESTAMPTZ,
    objective     TEXT,
    labels        TEXT[] NOT NULL DEFAULT '{}',
    source_feed   TEXT NOT NULL DEFAULT '',
    modified      TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_campaigns_name_trgm ON campaigns USING gin (name gin_trgm_ops);

-- ---------------------------------------------------------------------------
-- MITRE ATT&CK techniques (STIX attack-pattern)
-- ---------------------------------------------------------------------------
CREATE TABLE attack_patterns (
    stix_id       TEXT PRIMARY KEY REFERENCES stix_objects (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    description   TEXT,
    external_id   TEXT,                        -- e.g. T1566.001
    tactic        TEXT[],                     -- kill chain phase shortnames (tactics)
    platforms     TEXT[] NOT NULL DEFAULT '{}',
    detection     TEXT,
    domains       TEXT[] NOT NULL DEFAULT '{}', -- enterprise-attack | ics-attack | mobile-attack
    is_subtechnique BOOLEAN NOT NULL DEFAULT false,
    parent_id     TEXT,                        -- STIX id of parent technique
    revoked       BOOLEAN NOT NULL DEFAULT false,
    labels        TEXT[] NOT NULL DEFAULT '{}',
    source_feed   TEXT NOT NULL DEFAULT '',
    modified      TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_attack_patterns_external_id ON attack_patterns (external_id);
CREATE INDEX idx_attack_patterns_name_trgm   ON attack_patterns USING gin (name gin_trgm_ops);

-- ---------------------------------------------------------------------------
-- Vulnerabilities (CVEs, enriched with CVSS / EPSS / CISA KEV)
-- ---------------------------------------------------------------------------
CREATE TABLE vulnerabilities (
    cve_id        TEXT PRIMARY KEY,            -- CVE-2024-1234
    stix_id       TEXT REFERENCES stix_objects (id) ON DELETE SET NULL,
    description   TEXT,
    published     TIMESTAMPTZ,
    last_modified TIMESTAMPTZ,
    status        TEXT,
    cvss_score    NUMERIC(4,1),
    cvss_vector   TEXT,
    cvss_version  TEXT,                        -- 2.0 | 3.1 | 4.0
    severity      TEXT,                        -- CRITICAL | HIGH | MEDIUM | LOW | NONE
    cwes          TEXT[] NOT NULL DEFAULT '{}',
    refs          TEXT[] NOT NULL DEFAULT '{}',
    -- EPSS enrichment
    epss_score      NUMERIC(7,6),
    epss_percentile NUMERIC(6,5),
    epss_updated_at TIMESTAMPTZ,
    -- CISA KEV enrichment
    kev           BOOLEAN NOT NULL DEFAULT false,
    kev_date_added TIMESTAMPTZ,
    kev_due_date  TIMESTAMPTZ,
    kev_ransomware BOOLEAN NOT NULL DEFAULT false,
    kev_data      JSONB,
    -- provenance
    source_feed   TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_vulnerabilities_kev      ON vulnerabilities (kev) WHERE kev;
CREATE INDEX idx_vulnerabilities_severity ON vulnerabilities (severity);
CREATE INDEX idx_vulnerabilities_epss     ON vulnerabilities (epss_score DESC NULLS LAST);
CREATE INDEX idx_vulnerabilities_published ON vulnerabilities (published DESC);
CREATE INDEX idx_vulnerabilities_desc_trgm ON vulnerabilities USING gin (description gin_trgm_ops);

-- ---------------------------------------------------------------------------
-- STIX relationship objects (SROs) - feeds the relationship graph
-- ---------------------------------------------------------------------------
CREATE TABLE relationships (
    stix_id           TEXT PRIMARY KEY REFERENCES stix_objects (id) ON DELETE CASCADE,
    relationship_type TEXT NOT NULL,           -- uses | targets | indicates | related-to | ...
    source_ref        TEXT NOT NULL,
    target_ref        TEXT NOT NULL,
    source_type       TEXT NOT NULL,
    target_type       TEXT NOT NULL,
    description       TEXT,
    source_feed       TEXT NOT NULL DEFAULT '',
    modified          TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_relationships_source ON relationships (source_ref);
CREATE INDEX idx_relationships_target ON relationships (target_ref);
CREATE INDEX idx_relationships_type   ON relationships (relationship_type);

-- ---------------------------------------------------------------------------
-- Feed registry + sync run history
-- ---------------------------------------------------------------------------
CREATE TABLE feeds (
    id               TEXT PRIMARY KEY,         -- kev | epss | attack | nvd | otx
    name             TEXT NOT NULL,
    description      TEXT NOT NULL DEFAULT '',
    enabled          BOOLEAN NOT NULL DEFAULT true,
    interval_minutes INT NOT NULL DEFAULT 60,
    config           JSONB NOT NULL DEFAULT '{}',
    cursor           JSONB NOT NULL DEFAULT '{}',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE feed_runs (
    id          BIGSERIAL PRIMARY KEY,
    feed_id     TEXT NOT NULL REFERENCES feeds (id) ON DELETE CASCADE,
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    status      TEXT NOT NULL DEFAULT 'running',   -- running | success | failed
    trigger     TEXT NOT NULL DEFAULT 'schedule',  -- schedule | startup | manual
    stats       JSONB NOT NULL DEFAULT '{}',
    error       TEXT
);

CREATE INDEX idx_feed_runs_feed_started ON feed_runs (feed_id, started_at DESC);
