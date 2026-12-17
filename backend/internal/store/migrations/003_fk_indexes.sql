-- FK support indexes: without these, deleting stix_objects triggers a
-- sequential scan of the referencing table per deleted row.

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_stix_id ON vulnerabilities (stix_id);
