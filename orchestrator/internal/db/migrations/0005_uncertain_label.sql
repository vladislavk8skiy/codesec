-- «Не уверен» — сохранённый ответ эксперта без окончательного решения.
-- Транзакция сохраняет ограничение при повторном применении миграций.
BEGIN;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS label_comment TEXT;
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_label_check;
ALTER TABLE findings ADD CONSTRAINT findings_label_check
    CHECK (label IS NULL OR label IN ('true_positive', 'false_positive', 'wont_fix', 'uncertain'));
COMMIT;
