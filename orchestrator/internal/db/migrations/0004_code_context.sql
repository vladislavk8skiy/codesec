-- Окрестность строки предупреждения для карточки эксперта (п. 8.6 ГОСТ Р
-- 71207-2024: связь предупреждения с исходным кодом).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS code_context JSONB;
CREATE INDEX IF NOT EXISTS idx_scans_repo_url ON scans(repo_url);
