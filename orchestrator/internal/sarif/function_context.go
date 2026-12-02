package sarif

import (
	"regexp"
	"strings"

	"codesec-monitor/internal/domain"
)

// Контекст функции для языковой модели разметки (ML-003): тело функции,
// содержащей строку предупреждения, и определения вызываемых из неё функций
// и макросов того же файла. Разбор эвристический — по фигурным скобкам
// верхнего уровня с пропуском комментариев, строк и символьных литералов;
// система сборки и препроцессор не используются. Для языков без фигурных
// скобок верхнего уровня контекст не строится.

const (
	// FunctionContextMaxLines — предел длины тела функции в контексте.
	FunctionContextMaxLines = 400
	// CalleeMaxLines — предел длины одного определения вызываемой функции.
	CalleeMaxLines = 80
	// CalleesMax — сколько определений вызываемых функций и макросов сохраняется.
	CalleesMax = 8
	// signatureLookback — сколько строк выше открывающей скобки ищется имя функции.
	signatureLookback = 12
)

type topBlock struct {
	name       string
	start, end int // 1-based: первая строка сигнатуры и строка закрывающей скобки
	open       int // строка открывающей скобки
}

var (
	reLastIdent = regexp.MustCompile(`([A-Za-z_]\w*)\s*$`)
	reGoMethod  = regexp.MustCompile(`^\s*func\s*\([^)]*\)\s*([A-Za-z_]\w*)\s*\(`)
	reCall      = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\(`)
	reDefine    = regexp.MustCompile(`^\s*#\s*define\s+([A-Za-z_]\w*)`)
	keywords    = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "return": true,
		"sizeof": true, "typeof": true, "do": true, "else": true, "case": true, "defined": true,
		"__attribute__": true, "_Alignof": true, "alignof": true, "offsetof": true}
)

// cLike — языки, для которых строится контекст функции.
func cLike(language string) bool {
	switch strings.ToLower(language) {
	case "c", "c++", "cpp", "go", "java", "javascript", "typescript", "c#", "csharp", "rust", "kotlin":
		return true
	}
	return false
}

// topLevelBlocks возвращает блоки фигурных скобок глубины 0 с предполагаемым
// именем функции. Блоки struct/enum/union и инициализаторы массивов не являются
// функциями: у них нет имени, за которым следует «(» в сигнатуре.
func topLevelBlocks(lines []string) []topBlock {
	var blocks []topBlock
	depth := 0
	inBlockComment := false
	open := 0
	macro := false // строка директивы препроцессора или её продолжение
	for i, raw := range lines {
		cont := strings.HasSuffix(strings.TrimRight(raw, " \t"), "\\")
		if macro || (!inBlockComment && strings.HasPrefix(strings.TrimSpace(raw), "#")) {
			macro = cont
			continue
		}
		line := stripCode(raw, &inBlockComment)
		for _, ch := range line {
			switch ch {
			case '{':
				if depth == 0 {
					open = i + 1
				}
				depth++
			case '}':
				if depth > 0 {
					depth--
					if depth == 0 && open > 0 {
						b := topBlock{open: open, end: i + 1, start: open}
						b.name, b.start = signature(lines, open)
						if b.name != "" {
							blocks = append(blocks, b)
						}
						open = 0
					}
				}
			}
		}
	}
	return blocks
}

// signature ищет имя функции в строках до открывающей скобки (включительно):
// строки собираются вверх, пока не встретится пустая строка, конец объявления
// («;», «}») или директива препроцессора. Возвращает имя и первую строку сигнатуры.
func signature(lines []string, open int) (string, int) {
	from := open
	for k := open - 1; k >= 1 && k > open-signatureLookback; k-- {
		t := strings.TrimSpace(lines[k-1])
		if t == "" || strings.HasSuffix(t, ";") || strings.HasSuffix(t, "}") || strings.HasPrefix(t, "#") ||
			strings.HasSuffix(t, "*/") || strings.HasPrefix(t, "//") {
			break
		}
		from = k
	}
	head := strings.Join(lines[from-1:open], " ")
	if i := strings.Index(head, "{"); i >= 0 {
		head = head[:i]
	}
	if !strings.Contains(head, ")") {
		return "", open // struct, enum, инициализатор и т. п.
	}
	if strings.HasPrefix(strings.TrimSpace(head), "func (") { // метод Go: имя после получателя
		if m := reGoMethod.FindStringSubmatch(head); m != nil {
			return m[1], from
		}
		return "", open
	}
	if i := strings.Index(head, "("); i > 0 {
		if m := reLastIdent.FindStringSubmatch(head[:i]); m != nil && !keywords[m[1]] && m[1] != "func" {
			return m[1], from
		}
	}
	return "", open
}

// stripCode удаляет комментарии, строковые и символьные литералы.
func stripCode(line string, inBlock *bool) string {
	var b strings.Builder
	for i := 0; i < len(line); i++ {
		if *inBlock {
			if i+1 < len(line) && line[i] == '*' && line[i+1] == '/' {
				*inBlock = false
				i++
			}
			continue
		}
		c := line[i]
		if c == '/' && i+1 < len(line) {
			if line[i+1] == '/' {
				break
			}
			if line[i+1] == '*' {
				*inBlock = true
				i++
				continue
			}
		}
		if c == '"' || c == '\'' {
			q := c
			for i++; i < len(line) && line[i] != q; i++ {
				if line[i] == '\\' {
					i++
				}
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func joinLines(lines []string, from, to, limit int) string {
	if to-from+1 > limit {
		to = from + limit - 1
		return strings.Join(lines[from-1:to], "\n") + "\n/* ... truncated ... */"
	}
	return strings.Join(lines[from-1:to], "\n")
}

// macroDefinition возвращает #define NAME с продолжениями строк.
func macroDefinition(lines []string, name string) (string, bool) {
	for i, l := range lines {
		m := reDefine.FindStringSubmatch(l)
		if m == nil || m[1] != name {
			continue
		}
		j := i
		for j < len(lines)-1 && strings.HasSuffix(strings.TrimRight(lines[j], " \t"), "\\") && j-i < CalleeMaxLines {
			j++
		}
		return strings.Join(lines[i:j+1], "\n"), true
	}
	return "", false
}

// functionContext строит контекст функции для строки n файла rel.
func (c *sourceCache) functionContext(rel string, n int, language string) (string, string, []domain.CalleeDef) {
	if !cLike(language) {
		return "", "", nil
	}
	if _, ok := c.line(rel, n); !ok {
		return "", "", nil
	}
	lines := c.files[rel]
	blocks := topLevelBlocks(lines)
	var self *topBlock
	byName := map[string]topBlock{}
	for i := range blocks {
		b := blocks[i]
		if _, dup := byName[b.name]; !dup {
			byName[b.name] = b
		}
		if b.start <= n && n <= b.end {
			self = &blocks[i]
		}
	}
	if self == nil {
		return "", "", nil
	}
	body := joinLines(lines, self.start, self.end, FunctionContextMaxLines)
	var callees []domain.CalleeDef
	seen := map[string]bool{self.name: true}
	inBlock := false
	for k := self.open; k <= self.end && len(callees) < CalleesMax; k++ {
		code := stripCode(lines[k-1], &inBlock)
		for _, m := range reCall.FindAllStringSubmatch(code, -1) {
			name := m[1]
			if keywords[name] || seen[name] || len(callees) >= CalleesMax {
				continue
			}
			seen[name] = true
			if b, ok := byName[name]; ok {
				callees = append(callees, domain.CalleeDef{Kind: "function", Name: name,
					Code: joinLines(lines, b.start, b.end, CalleeMaxLines)})
			} else if def, ok := macroDefinition(lines, name); ok {
				callees = append(callees, domain.CalleeDef{Kind: "macro", Name: name, Code: def})
			}
		}
	}
	return self.name, body, callees
}
