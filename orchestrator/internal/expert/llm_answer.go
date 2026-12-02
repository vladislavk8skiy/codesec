package expert

import (
	"strings"
	"unicode/utf8"

	"codesec-monitor/internal/events"
)

// Ограничения на сохраняемый ответ языковой модели (символов). Сервис оценки уже
// обрезает обоснование до 2000 и строку до 500; здесь ограничение повторяется,
// чтобы размер строки в БД не зависел от отправителя артефакта.
const (
	maxLLMReasoning = 2000
	maxLLMGuardLine = 500
)

// llmAnswerFields — проверенный ответ языковой модели для строки предупреждения.
type llmAnswerFields struct {
	Verdict    string
	Confidence int // 1–5; 0 — нет
	GuardLine  string
	Reasoning  string
}

// llmAnswer отбирает из оценки ответ языковой модели. Текст недоверенный
// (в анализируемом коде возможны внедрённые инструкции): он хранится как есть,
// без NUL и с ограничением длины, и показывается только с экранированием.
// Ответ без оценки или с вердиктом не из REAL/FALSE не сохраняется: такой
// оценки языковая модель не давала. Ошибкой артефакта это не считается.
func llmAnswer(s events.Score) llmAnswerFields {
	if !s.Scored || (s.LLMVerdict != "REAL" && s.LLMVerdict != "FALSE") {
		return llmAnswerFields{}
	}
	a := llmAnswerFields{Verdict: s.LLMVerdict, GuardLine: cleanText(s.LLMGuardLine, maxLLMGuardLine),
		Reasoning: cleanText(s.LLMReasoning, maxLLMReasoning)}
	if s.LLMConfidence >= 1 && s.LLMConfidence <= 5 {
		a.Confidence = s.LLMConfidence
	}
	return a
}

// cleanText убирает NUL (PostgreSQL TEXT его не принимает) и недопустимые
// последовательности UTF-8, обрезает пробелы и ограничивает длину в символах.
func cleanText(s string, limit int) string {
	s = strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "�"))
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return strings.TrimSpace(string([]rune(s)[:limit]))
}
