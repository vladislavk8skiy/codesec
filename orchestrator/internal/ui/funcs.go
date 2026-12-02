package ui

import (
	"fmt"
	"html/template"
	"path"
	"strings"
	"time"
	_ "time/tzdata" // зоны времени в бинарнике: в образе может не быть tzdata

	"codesec-monitor/internal/calibration"
	"codesec-monitor/internal/domain"
)

// Время в интерфейсе — московское (пользователи модуля в РФ); зона берётся
// из tzdata образа, при её отсутствии — фиксированное смещение UTC+3.
var msk = func() *time.Location {
	if l, err := time.LoadLocation("Europe/Moscow"); err == nil {
		return l
	}
	return time.FixedZone("MSK", 3*3600)
}()

var funcs = template.FuncMap{
	"triageMode": calibration.Mode,
	"share": func(a, b int) string {
		if b <= 0 {
			return "—"
		}
		return strings.Replace(fmt.Sprintf("%.0f %%", float64(a)*100/float64(b)), ".", ",", 1)
	},
	"progress": func(n, of int) int {
		if of <= 0 || n >= of {
			return 100
		}
		return n * 100 / of
	},
	"pctf": func(f float64) string { return fmt.Sprintf("%.0f %%", f*100) },
	"short": func(s string) string {
		if len(s) > 10 {
			return s[:10]
		}
		return s
	},
	"dt": func(t any) string {
		switch v := t.(type) {
		case time.Time:
			return v.In(msk).Format("02.01.2006 15:04")
		case *time.Time:
			if v == nil {
				return "—"
			}
			return v.In(msk).Format("02.01.2006 15:04")
		}
		return ""
	},
	"date": func(t time.Time) string { return t.In(msk).Format("02.01.2006") },
	"pct":  func(p float64) string { return fmt.Sprintf("%.0f", p*100) },
	"p3":   func(p float64) string { return fmt.Sprintf("%.3f", p) },
	"repoName": func(u string) string {
		u = strings.TrimSuffix(strings.TrimSuffix(u, "/"), ".git")
		if i := strings.Index(u, "://"); i >= 0 {
			u = u[i+3:]
		}
		parts := strings.Split(u, "/")
		if len(parts) >= 2 {
			return parts[len(parts)-2] + "/" + parts[len(parts)-1]
		}
		return path.Base(u)
	},
	"labelRu": func(l domain.Label) string {
		switch l {
		case domain.LabelTruePositive:
			return "истинное"
		case domain.LabelFalsePositive:
			return "ложное"
		case domain.LabelUncertain:
			return "недостаточно оснований"
		case domain.LabelWontFix:
			return "истинное, но не требующее исправлений кода"
		}
		return "не размечено"
	},
	"labelHelp": func(l domain.Label) string {
		switch l {
		case domain.LabelTruePositive:
			return "Есть основания считать, что описанная анализатором ошибка возможна"
		case domain.LabelFalsePositive:
			return "Есть основания считать, что описанная ошибка в данном контексте невозможна"
		case domain.LabelUncertain:
			return "Оснований для однозначного решения пока недостаточно"
		case domain.LabelWontFix:
			return "Есть основания считать, что ошибка возможна, но принято решение не исправлять код"
		}
		return ""
	},
	"sourceRu": func(s domain.LabelSource) string {
		switch s {
		case domain.LabelSourceManual:
			return "эксперт"
		case domain.LabelSourceInherited:
			return "перенесена из прошлого запуска"
		case domain.LabelSourceJuliet:
			return "Juliet"
		}
		return ""
	},
	"statusRu": func(s domain.ScanStatus) string {
		switch s {
		case domain.ScanStatusPending:
			return "в очереди"
		case domain.ScanStatusRunning:
			return "выполняется"
		case domain.ScanStatusCompleted:
			return "завершён"
		case domain.ScanStatusPartial:
			return "частичный результат"
		case domain.ScanStatusFailed:
			return "ошибка"
		}
		return string(s)
	},
	"sevRu": func(s string) string {
		switch s {
		case "CRITICAL":
			return "критический"
		case "HIGH":
			return "высокий"
		case "MEDIUM":
			return "средний"
		case "LOW":
			return "низкий"
		}
		return s
	},
	"lower": strings.ToLower,
	"abs": func(n int) int {
		if n < 0 {
			return -n
		}
		return n
	},
	"add":    func(a, b int) int { return a + b },
	"isLine": func(n, line int) bool { return n == line },
	"labels": func() []domain.Label {
		return []domain.Label{domain.LabelTruePositive, domain.LabelFalsePositive, domain.LabelWontFix, domain.LabelUncertain}
	},
	"sourceName": func(s string) string {
		if s == "sarif-import" {
			return "импорт SARIF"
		}
		return "запуск модулем"
	},
	// Ответ языковой модели — недоверенный текст: выводится только через
	// экранирование html/template, без template.HTML.
	"llmVerdictRu": func(v string) string {
		switch v {
		case "REAL":
			return "истинное"
		case "FALSE":
			return "ложное"
		}
		return ""
	},
	// llmGuard — процитированная строка; NONE и пустая не показываются.
	"llmGuard": func(s string) string {
		if s = strings.TrimSpace(s); strings.EqualFold(s, "NONE") {
			return ""
		}
		return s
	},
	// llmHint — начало обоснования для всплывающей подсказки в таблице.
	"llmHint": func(s string) string { return clip(strings.Join(strings.Fields(s), " "), llmHintRunes) },
}

// llmHintRunes — длина начала обоснования в подсказке таблицы, символов.
const llmHintRunes = 300

// clip обрезает строку до n символов (рун), отмечая обрезку многоточием.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return strings.TrimSpace(string(r[:n-1])) + "…"
}
