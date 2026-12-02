package scanners

import (
	"strings"
	"unicode/utf8"

	"codesec-monitor/internal/domain"
)

// secretMask заменяет скрытую часть строки с секретом.
const secretMask = "••••••••"

// maskSecretLine скрывает секрет в строке кода. Если известна начальная
// колонка совпадения (1-based, в байтах, как в SARIF gitleaks), скрывается
// всё от неё до конца строки, кроме первых четырёх символов совпадения;
// иначе — вся строка после отступа, кроме первых четырёх символов.
// Скрытие с запасом допустимо: эксперту нужен вид секрета и место, а не
// его значение (значение доступно в самом репозитории).
func maskSecretLine(line string, column int) string {
	start := 0
	if column > 0 && column-1 < len(line) {
		start = column - 1
	} else {
		start = len(line) - len(strings.TrimLeft(line, " \t"))
	}
	for start > 0 && !utf8.RuneStart(line[start]) {
		start--
	}
	rest := line[start:]
	keep, n := 0, 0
	for keep < len(rest) && n < 4 {
		_, size := utf8.DecodeRuneInString(rest[keep:])
		keep += size
		n++
	}
	if keep >= len(rest) {
		return line[:start] + secretMask
	}
	return line[:start] + rest[:keep] + secretMask
}

// maskSecretFinding убирает значение секрета из всех текстовых полей
// предупреждения, которые сохраняются и показываются в интерфейсе: строки
// предупреждения, окрестности кода, контекста функции и пути данных.
// Отпечаток вычисляется до вызова и в виде хеша значения не раскрывает.
func maskSecretFinding(f *domain.Finding) {
	last := f.EndLine
	if last < f.Line {
		last = f.Line
	}
	hit := func(n int) bool { return n >= f.Line && n <= last }
	if f.CodeLine != "" {
		f.CodeLine = maskSecretLine(f.CodeLine, -1)
	}
	for i := range f.CodeContext {
		if hit(f.CodeContext[i].N) {
			col := -1
			if f.CodeContext[i].N == f.Line {
				col = f.Column
			}
			f.CodeContext[i].Text = maskSecretLine(f.CodeContext[i].Text, col)
		}
	}
	for i := range f.DataFlow {
		if f.DataFlow[i].Code != "" {
			f.DataFlow[i].Code = maskSecretLine(f.DataFlow[i].Code, -1)
		}
	}
	f.FlowCode = ""
	f.FunctionName, f.FunctionContext, f.Callees = "", "", nil
}
