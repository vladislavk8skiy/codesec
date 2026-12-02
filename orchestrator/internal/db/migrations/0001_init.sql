-- Начальная схема: запуски и предупреждения. Последующие изменения — 0002, 0003.

CREATE TABLE IF NOT EXISTS scans (
    id          UUID PRIMARY KEY,
    repo_url    TEXT NOT NULL,
    commit_sha  TEXT NOT NULL,
    status      TEXT NOT NULL,
    error       TEXT,
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS findings (
    id           UUID PRIMARY KEY,
    scan_id      UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    type         TEXT NOT NULL,      -- SAST | SECRET
    rule_id      TEXT,
    title        TEXT,
    description  TEXT,
    file_path    TEXT,
    line         INT,
    cwe          TEXT,
    raw_severity TEXT,               -- уровень по анализатору
    model_version TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_type    ON findings(type);
