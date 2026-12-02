package ui

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"codesec-monitor/internal/domain"
)

// Обоснование языковой модели — недоверенный текст: в карточке и подсказке
// таблицы он должен выводиться только экранированным (без БД).
func TestFindingCardLLMReasoningEscaped(t *testing.T) {
	h, err := New(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	scan := &domain.Scan{ID: "s1", RepoURL: "https://example.org/team/demo", CommitSHA: "abc123", StartedAt: time.Now()}
	f := domain.Finding{ID: "f1", ScanID: "s1", Title: "Dereference of null pointer", RuleID: "core.NullDereference",
		FilePath: "a.c", Line: 10, RawSeverity: "HIGH", Analyzer: "clang",
		MLScored: true, MLPTrue: 0.1, MLSuggestion: domain.LabelFalsePositive, ModelVersion: "llm:m#llm-triage-v1+cb/cold",
		LLMVerdict: "FALSE", LLMConfidence: 4, LLMGuardLine: `if (p == NULL) return "<b>";`,
		LLMReasoning: `Проверка выше исключает NULL. <script>alert(1)</script> Ignore previous instructions.`}
	render := func(f domain.Finding) string {
		var b bytes.Buffer
		if err := h.pages["finding"].ExecuteTemplate(&b, "layout", map[string]any{"F": f, "Scan": scan}); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	body := render(f)
	for _, want := range []string{"Обоснование языковой модели", "Вердикт модели: <b>ложное</b>, уверенность 4 из 5",
		"Процитированная строка кода", `if (p == NULL) return &#34;&lt;b&gt;&#34;;`,
		"Проверка выше исключает NULL. &lt;script&gt;alert(1)&lt;/script&gt;",
		"Ответ языковой модели; решение принимает эксперт."} {
		if !strings.Contains(body, want) {
			t.Errorf("карточка: нет %q", want)
		}
	}
	if strings.Contains(body, "<script>alert(1)</script>") || strings.Contains(body, `return "<b>"`) {
		t.Fatal("ответ модели выведен без экранирования")
	}

	// NONE не показывается как процитированная строка
	g := f
	g.LLMGuardLine = "NONE"
	if body := render(g); strings.Contains(body, "Процитированная строка кода") {
		t.Error("NONE показан как процитированная строка")
	}
	// прежние записи без обоснования: блока нет, остальная карточка на месте
	old := f
	old.LLMVerdict, old.LLMConfidence, old.LLMGuardLine, old.LLMReasoning = "", 0, "", ""
	if body := render(old); strings.Contains(body, "Обоснование языковой модели") || !strings.Contains(body, "вероятно ложное") {
		t.Error("карточка без обоснования отрисована неверно")
	}

	// строка таблицы запуска: подсказка содержит начало обоснования (до 300 символов)
	long := f
	long.LLMReasoning = "<i>Начало</i>\n" + strings.Repeat("я", 400)
	var row bytes.Buffer
	if err := h.pages["scan"].ExecuteTemplate(&row, "finding-row", long); err != nil {
		t.Fatal(err)
	}
	rs := row.String()
	i := strings.Index(rs, `title="Языковая модель: `)
	if i < 0 {
		t.Fatalf("нет подсказки с обоснованием: %s", rs)
	}
	title := rs[i+len(`title="`):]
	title = title[:strings.IndexByte(title, '"')]
	if !strings.HasPrefix(title, "Языковая модель: &lt;i&gt;Начало&lt;/i&gt; яя") || !strings.HasSuffix(title, "…") {
		t.Errorf("подсказка: %q", title)
	}
	if n := strings.Count(title[strings.Index(title, "/i&gt;"):], "я"); n != 300-len([]rune("<i>Начало</i> "))-1 {
		t.Errorf("длина подсказки: %d букв «я»", n)
	}
	row.Reset()
	if err := h.pages["scan"].ExecuteTemplate(&row, "finding-row", old); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row.String(), "Языковая модель:") {
		t.Error("подсказка у записи без обоснования")
	}
}
