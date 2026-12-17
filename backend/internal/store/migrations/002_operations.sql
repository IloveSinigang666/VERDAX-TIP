-- Operations: investigations, reports, platform settings

CREATE TABLE investigations (
    id          BIGSERIAL PRIMARY KEY,
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'open',   -- open | in-progress | closed
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE investigation_items (
    id               BIGSERIAL PRIMARY KEY,
    investigation_id BIGINT NOT NULL REFERENCES investigations (id) ON DELETE CASCADE,
    stix_id          TEXT NOT NULL,
    object_type      TEXT NOT NULL DEFAULT '',
    object_name      TEXT NOT NULL DEFAULT '',
    note             TEXT NOT NULL DEFAULT '',
    added_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (investigation_id, stix_id)
);

CREATE INDEX idx_investigation_items_inv ON investigation_items (investigation_id);

CREATE TABLE reports (
    id               BIGSERIAL PRIMARY KEY,
    title            TEXT NOT NULL,
    investigation_id BIGINT REFERENCES investigations (id) ON DELETE SET NULL,
    format           TEXT NOT NULL DEFAULT 'markdown',
    content          TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
