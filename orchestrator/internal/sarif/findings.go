package sarif

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"codesec-monitor/internal/domain"
)

// Options — параметры приведения SARIF к находкам.
type Options struct {
	ScanID string
	// RepoRoot — корень, относительно которого анализатор записал пути
	// (обычно рабочая копия, на которой его запускали). Этот префикс
	// отрезается от путей в SARIF.
	RepoRoot string
	// SourceDir — рабочая копия того же коммита, из которой читаются строки
	// кода для отпечатков. По умолчанию совпадает с RepoRoot. Если пути в
	// SARIF абсолютные и не начинаются с RepoRoot (SARIF получен на другой
	// машине, например в CI), путь сопоставляется с файлами SourceDir по
	// самому длинному совпадающему окончанию.
	//
	// Без исходного кода отпечаток строится по фрагменту кода из SARIF
	// (region.snippet), а при его отсутствии — по номеру строки; такой
	// отпечаток не переживает сдвиг строк.
	SourceDir string
}

// ToFindings приводит все результаты всех run к domain.Finding.
func ToFindings(l *Log, opt Options) []domain.Finding {
	// SourceDir не подставляется из RepoRoot: RepoRoot приходит из запроса
	// импорта и указывает на чужую файловую систему; читать по нему файлы
	// модуля нельзя. Без рабочей копии отпечатки строятся без кода.
	src := newSourceCache(opt.SourceDir)
	now := time.Now().UTC()
	var out []domain.Finding

	for ri := range l.Runs {
		run := &l.Runs[ri]
		analyzer := run.Tool.Driver.Name
		version := run.Tool.Driver.SemanticVersion
		if version == "" {
			version = run.Tool.Driver.Version
		}

		for i := range run.Results {
			res := &run.Results[i]
			f := domain.Finding{
				ID:              uuid.NewString(),
				ScanID:          opt.ScanID,
				Type:            domain.FindingTypeSAST,
				RuleID:          res.RuleID,
				Title:           firstLine(res.Message.Text),
				Description:     res.Message.Text,
				CWE:             run.CWE(res),
				RawSeverity:     levelToSeverity(run.Level(res)),
				Analyzer:        analyzer,
				AnalyzerVersion: version,
				CreatedAt:       now,
			}
			var snippet string
			if len(res.Locations) > 0 && res.Locations[0].PhysicalLocation != nil {
				pl := res.Locations[0].PhysicalLocation
				f.FilePath = src.resolve(RelPath(pl.ArtifactLocation.URI, opt.RepoRoot))
				if pl.Region != nil {
					f.Line = pl.Region.StartLine
					f.Column = pl.Region.StartColumn
					f.EndLine = pl.Region.EndLine
					if pl.Region.Snippet != nil {
						snippet = pl.Region.Snippet.Text
					}
				}
			}
			f.Language = LanguageOf(f.FilePath)
			f.DataFlow = dataFlow(res, opt.RepoRoot, src)
			f.CodeLine, f.FlowCode, f.FlowLines = codeContext(src, f.FilePath, f.Line, f.DataFlow)
			f.CodeContext = src.around(f.FilePath, f.Line, ContextLines)
			f.FunctionName, f.FunctionContext, f.Callees = src.functionContext(f.FilePath, f.Line, f.Language)

			anchor, ok := src.line(f.FilePath, f.Line)
			if !ok {
				anchor = snippet
			}
			if strings.TrimSpace(anchor) == "" {
				anchor = "L" + strconv.Itoa(f.Line)
			}
			f.Fingerprint = baseFingerprint(analyzer, f.RuleID, f.FilePath, anchor)
			out = append(out, f)
		}
	}
	disambiguate(out)
	return out
}

// FingerprintFor — отпечаток для предупреждений, полученных не из SARIF
// (например, gitleaks): то же правило, anchor — текст строки или фрагмента.
func FingerprintFor(analyzer, rule, file, anchor string) string {
	return baseFingerprint(analyzer, rule, file, anchor) + ":0"
}

// baseFingerprint — хеш от анализатора, правила, файла и нормализованного
// текста строки с предупреждением. Номер строки в хеш не входит, поэтому
// вставка кода выше по файлу отпечаток не меняет.
func baseFingerprint(analyzer, rule, file, lineText string) string {
	h := sha256.New()
	for _, part := range []string{analyzer, rule, file, normalize(lineText)} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// disambiguate добавляет порядковый номер к одинаковым отпечаткам (одна и
// та же строка кода встречается в файле несколько раз). Порядок — по
// номеру строки, поэтому номер устойчив, пока не меняется порядок повторов.
// Redisambiguate пересчитывает порядковые номера отпечатков для объединения
// результатов нескольких отчётов (например, единиц трансляции Clang): номер
// снимается и назначается заново по всему объединённому списку.
func Redisambiguate(fs []domain.Finding) {
	for i := range fs {
		if j := strings.LastIndexByte(fs[i].Fingerprint, ':'); j > 0 {
			fs[i].Fingerprint = fs[i].Fingerprint[:j]
		}
	}
	disambiguate(fs)
}

func disambiguate(fs []domain.Finding) {
	groups := map[string][]int{}
	for i := range fs {
		groups[fs[i].Fingerprint] = append(groups[fs[i].Fingerprint], i)
	}
	for fp, idx := range groups {
		sort.SliceStable(idx, func(a, b int) bool {
			if fs[idx[a]].Line != fs[idx[b]].Line {
				return fs[idx[a]].Line < fs[idx[b]].Line
			}
			return fs[idx[a]].Column < fs[idx[b]].Column
		})
		for k, i := range idx {
			fs[i].Fingerprint = fp + ":" + strconv.Itoa(k)
		}
	}
}

func normalize(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func dataFlow(res *Result, root string, src *sourceCache) []domain.FlowStep {
	if len(res.CodeFlows) == 0 || len(res.CodeFlows[0].ThreadFlows) == 0 {
		return nil
	}
	tf := res.CodeFlows[0].ThreadFlows[0]
	steps := make([]domain.FlowStep, 0, len(tf.Locations))
	for _, l := range tf.Locations {
		pl := l.Location.PhysicalLocation
		if pl == nil {
			continue
		}
		st := domain.FlowStep{FilePath: src.resolve(RelPath(pl.ArtifactLocation.URI, root))}
		if pl.Region != nil {
			st.Line = pl.Region.StartLine
			st.Column = pl.Region.StartColumn
		}
		if l, ok := src.line(st.FilePath, st.Line); ok {
			st.Code = strings.TrimSpace(l)
		}
		if l.Location.Message != nil {
			st.Message = l.Location.Message.Text
		}
		steps = append(steps, st)
	}
	return steps
}

var commentRe = regexp.MustCompile(`/\*.*?\*/|//.*$`)

// StripCode убирает из строки комментарии /* … */ и // … и схлопывает
// пробелы. Правило совпадает с experiments/juliet/label.py (code_line):
// признаки при обучении и при работе модуля строятся одинаково.
func StripCode(line string) string {
	return strings.Join(strings.Fields(commentRe.ReplaceAllString(line, " ")), " ")
}

// codeContext возвращает строку предупреждения и строки пути данных без
// комментариев. Строки пути — уникальные пары (файл, строка) в порядке
// появления, непустые, через " ; "; flowLines — число таких пар.
func codeContext(src *sourceCache, file string, line int, flow []domain.FlowStep) (code, flowCode string, flowLines int) {
	if l, ok := src.line(file, line); ok {
		code = StripCode(l)
	}
	type key struct {
		file string
		line int
	}
	seen := map[key]bool{}
	var parts []string
	for _, st := range flow {
		k := key{st.FilePath, st.Line}
		if st.Line <= 0 || seen[k] {
			continue
		}
		seen[k] = true
		flowLines++
		if l, ok := src.line(st.FilePath, st.Line); ok {
			if c := StripCode(l); c != "" {
				parts = append(parts, c)
			}
		}
	}
	return code, strings.Join(parts, " ; "), flowLines
}

func levelToSeverity(level string) string {
	switch strings.ToLower(level) {
	case "error":
		return "HIGH"
	case "warning", "":
		// по спецификации SARIF уровень по умолчанию — warning
		return "MEDIUM"
	default: // note, none
		return "LOW"
	}
}

// LanguageOf определяет язык по расширению файла.
func LanguageOf(p string) string {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".c", ".h":
		return "C"
	case ".cc", ".cpp", ".cxx", ".hpp", ".hh":
		return "C++"
	case ".go":
		return "Go"
	case ".py":
		return "Python"
	case ".java":
		return "Java"
	}
	return ""
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "…"
	}
	return s
}

// sourceCache читает строки файлов рабочей копии для отпечатков.
type sourceCache struct {
	root     string
	files    map[string][]string
	resolved map[string]string
}

func newSourceCache(root string) *sourceCache {
	return &sourceCache{root: root, files: map[string][]string{}, resolved: map[string]string{}}
}

// resolve приводит абсолютный путь из чужой файловой системы к пути внутри
// рабочей копии: отбрасывает ведущие компоненты, пока файл не найдётся.
// Относительные пути и пути, которых нет в рабочей копии, не меняются.
func (c *sourceCache) resolve(p string) string {
	if c.root == "" || !strings.HasPrefix(p, "/") {
		return p
	}
	if strings.Contains("/"+p+"/", "/../") {
		return p
	}
	if r, ok := c.resolved[p]; ok {
		return r
	}
	r := p
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i := 0; i < len(parts); i++ {
		cand := strings.Join(parts[i:], "/")
		full, ok := c.inside(cand)
		if !ok {
			continue
		}
		if st, err := os.Stat(full); err == nil && !st.IsDir() {
			r = cand
			break
		}
	}
	c.resolved[p] = r
	return r
}

// ContextLines — сколько строк до и после строки предупреждения сохраняется
// для просмотра экспертом.
const ContextLines = 6

// around возвращает строки [n−k, n+k] файла (в пределах файла).
func (c *sourceCache) around(rel string, n, k int) []domain.SourceLine {
	if _, ok := c.line(rel, n); !ok {
		return nil
	}
	lines := c.files[rel]
	from, to := max(1, n-k), min(len(lines), n+k)
	out := make([]domain.SourceLine, 0, to-from+1)
	for i := from; i <= to; i++ {
		out = append(out, domain.SourceLine{N: i, Text: lines[i-1]})
	}
	return out
}

func (c *sourceCache) line(rel string, n int) (string, bool) {
	if c.root == "" || rel == "" || n <= 0 {
		return "", false
	}
	lines, ok := c.files[rel]
	if !ok {
		if full, inside := c.inside(rel); inside {
			lines = readLines(full)
		}
		c.files[rel] = lines
	}
	if n > len(lines) {
		return "", false
	}
	return lines[n-1], true
}

// inside возвращает путь файла рабочей копии для относительного пути rel,
// если он после разрешения символических ссылок остаётся внутри корня.
// Абсолютные пути, «..» и ссылки за пределы рабочей копии отвергаются:
// пути берутся из SARIF и из репозитория и считаются недоверенными.
func (c *sourceCache) inside(rel string) (string, bool) {
	if c.root == "" || rel == "" || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") {
		return "", false
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", false
	}
	root, err := filepath.EvalSymlinks(c.root)
	if err != nil {
		return "", false
	}
	full, err := filepath.EvalSymlinks(filepath.Join(root, clean))
	if err != nil {
		return "", false
	}
	if r, err := filepath.Rel(root, full); err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", false
	}
	return full, true
}

func readLines(p string) []string {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}
