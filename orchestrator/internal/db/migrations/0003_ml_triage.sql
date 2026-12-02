-- Оценка модели разметки вместо оценки «риска»; поля композиционного
-- анализа (CVSS, EPSS, пакеты) удалены вместе с SCA.

ALTER TABLE findings ADD COLUMN IF NOT EXISTS code_line     TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS flow_code     TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS flow_lines    INT NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ml_scored     BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ml_p_true     DOUBLE PRECISION;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ml_suggestion TEXT;

ALTER TABLE findings DROP COLUMN IF EXISTS package_name;
ALTER TABLE findings DROP COLUMN IF EXISTS package_version;
ALTER TABLE findings DROP COLUMN IF EXISTS cvss_score;
ALTER TABLE findings DROP COLUMN IF EXISTS epss_score;
ALTER TABLE findings DROP COLUMN IF EXISTS has_public_exploit;
ALTER TABLE findings DROP COLUMN IF EXISTS is_reachable;
ALTER TABLE findings DROP COLUMN IF EXISTS dependency_depth;
ALTER TABLE findings DROP COLUMN IF EXISTS days_since_disclosure;
ALTER TABLE findings DROP COLUMN IF EXISTS is_directly_imported;
ALTER TABLE findings DROP COLUMN IF EXISTS historical_fix_rate_percent;
ALTER TABLE findings DROP COLUMN IF EXISTS component_criticality;
ALTER TABLE findings DROP COLUMN IF EXISTS risk_score;
ALTER TABLE findings DROP COLUMN IF EXISTS risk_level;
ALTER TABLE findings DROP COLUMN IF EXISTS ml_confidence;

DROP INDEX IF EXISTS idx_findings_risk_level;
DROP TABLE IF EXISTS model_versions;
