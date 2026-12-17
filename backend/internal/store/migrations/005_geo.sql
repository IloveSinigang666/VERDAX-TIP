-- Geo activity: country attribution for indicators (attack origins).

ALTER TABLE indicators ADD COLUMN IF NOT EXISTS country_code TEXT;

CREATE INDEX IF NOT EXISTS idx_indicators_country
    ON indicators (country_code) WHERE country_code IS NOT NULL;
