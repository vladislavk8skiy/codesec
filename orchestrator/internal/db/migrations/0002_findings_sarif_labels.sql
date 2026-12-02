-- Модель находки под вариант Б: анализатор, путь данных, отпечаток, разметка
-- (ГОСТ Р 71207-2024: п. 5.5 — разметка, пп. 8.8–8.9 — хранение и
-- сравнение запусков, п. 8.11 — SARIF).

ALTER TABLE scans ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'scan'; -- scan | sarif-import

ALTER TABLE findings ADD COLUMN IF NOT EXISTS analyzer         TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS analyzer_version TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS language         TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS column_start     INT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS end_line         INT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS data_flow        JSONB;          -- шаги пути данных (SARIF codeFlows)
ALTER TABLE findings ADD COLUMN IF NOT EXISTS flow_length      INT NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS fingerprint      TEXT;           -- устойчивый идентификатор предупреждения
ALTER TABLE findings ADD COLUMN IF NOT EXISTS label            TEXT;           -- true_positive | false_positive | wont_fix
ALTER TABLE findings ADD COLUMN IF NOT EXISTS label_source     TEXT;           -- manual | inherited | juliet
ALTER TABLE findings ADD COLUMN IF NOT EXISTS labeled_at       TIMESTAMPTZ;

DO $$ BEGIN
    ALTER TABLE findings ADD CONSTRAINT findings_label_check
        CHECK (label IS NULL OR label IN ('true_positive', 'false_positive', 'wont_fix'));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
