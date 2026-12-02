-- Ответ языковой модели, давшей оценку предупреждения: вердикт REAL/FALSE,
-- уверенность 1–5, процитированная строка и обоснование (для карточки эксперта).
-- У прежних строк значения NULL — интерфейс блок обоснования не показывает.

ALTER TABLE findings ADD COLUMN IF NOT EXISTS llm_verdict    TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS llm_confidence INT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS llm_guard_line TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS llm_reasoning  TEXT;
