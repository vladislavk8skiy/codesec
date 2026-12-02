package sarif

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// testdata/clang.sarif и testdata/semgrep.sarif — реальный вывод
// Clang Static Analyzer 18.1.3 и Semgrep OSS 1.177.0 на testdata/src.
// В clang.sarif абсолютный путь к src заменён на file:///repo/.

func load(t *testing.T, name string) *Log {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	l, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestClangSARIF(t *testing.T) {
	fs := ToFindings(load(t, "clang.sarif"), Options{ScanID: "s1", RepoRoot: "/repo"})
	if len(fs) != 3 {
		t.Fatalf("ожидалось 3 предупреждения, получено %d", len(fs))
	}
	f := fs[0]
	if f.Analyzer != "clang" || !strings.Contains(f.AnalyzerVersion, "18.1.3") {
		t.Errorf("анализатор = %q %q", f.Analyzer, f.AnalyzerVersion)
	}
	if f.FilePath != "cmd.c" || f.Line != 13 || f.Language != "C" {
		t.Errorf("место = %s:%d (%s)", f.FilePath, f.Line, f.Language)
	}
	if f.RuleID != "alpha.security.taint.TaintPropagation" {
		t.Errorf("правило = %s", f.RuleID)
	}
	if len(f.DataFlow) != 7 {
		t.Fatalf("путь данных: %d шагов, ожидалось 7", len(f.DataFlow))
	}
	if f.DataFlow[0].FilePath != "cmd.c" || f.DataFlow[0].Line == 0 {
		t.Errorf("первый шаг пути: %+v", f.DataFlow[0])
	}
	if f.RawSeverity != "MEDIUM" {
		t.Errorf("уровень = %s (warning → MEDIUM)", f.RawSeverity)
	}
}

func TestSemgrepSARIF(t *testing.T) {
	fs := ToFindings(load(t, "semgrep.sarif"), Options{ScanID: "s1", RepoRoot: "testdata"})
	if len(fs) == 0 {
		t.Fatal("нет предупреждений")
	}
	f := fs[0]
	if f.Analyzer != "Semgrep OSS" || f.AnalyzerVersion != "1.177.0" {
		t.Errorf("анализатор = %q %q", f.Analyzer, f.AnalyzerVersion)
	}
	if f.CWE != "CWE-78" {
		t.Errorf("CWE = %q", f.CWE)
	}
	if f.FilePath != "src/cmd.c" || f.Language != "C" {
		t.Errorf("файл = %s (%s)", f.FilePath, f.Language)
	}
	if f.RawSeverity != "HIGH" {
		t.Errorf("уровень = %s (error → HIGH)", f.RawSeverity)
	}
	if len(fs) != 2 {
		t.Fatalf("ожидалось 2 предупреждения (C и Go), получено %d", len(fs))
	}
	if g := fs[1]; g.Language != "Go" || g.CWE != "CWE-89" || g.FilePath != "src/store.go" {
		t.Errorf("Go-предупреждение: %s %s %s", g.FilePath, g.Language, g.CWE)
	}
}

// Отпечаток не должен меняться, если выше по файлу вставили строки.
func TestFingerprintStableUnderLineShift(t *testing.T) {
	dir := t.TempDir()
	orig, err := os.ReadFile("testdata/src/cmd.c")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cmd.c"), orig, 0o644); err != nil {
		t.Fatal(err)
	}
	rebase := func(l *Log, shift int) *Log {
		for ri := range l.Runs {
			for i := range l.Runs[ri].Results {
				pl := l.Runs[ri].Results[i].Locations[0].PhysicalLocation
				pl.Region.StartLine += shift
				pl.ArtifactLocation.URI = strings.Replace(pl.ArtifactLocation.URI, "file:///repo", "file://"+dir, 1)
			}
		}
		return l
	}
	before := ToFindings(rebase(load(t, "clang.sarif"), 0), Options{RepoRoot: dir, SourceDir: dir})

	// Сдвигаем код на 3 строки, номера строк в SARIF — так же.
	shifted := "/* a */\n/* b */\n/* c */\n" + string(orig)
	if err := os.WriteFile(filepath.Join(dir, "cmd.c"), []byte(shifted), 0o644); err != nil {
		t.Fatal(err)
	}
	after := ToFindings(rebase(load(t, "clang.sarif"), 3), Options{RepoRoot: dir, SourceDir: dir})

	if len(before) != len(after) {
		t.Fatalf("разное число предупреждений: %d и %d", len(before), len(after))
	}
	for i := range before {
		if strings.HasPrefix(before[i].FilePath, "/") {
			t.Fatalf("путь не приведён к относительному: %s", before[i].FilePath)
		}
		if before[i].Fingerprint != after[i].Fingerprint {
			t.Errorf("отпечаток %d изменился: %s → %s", i, before[i].Fingerprint, after[i].Fingerprint)
		}
	}
}

// Одинаковые строки кода (два вызова system(cmd)) дают разные отпечатки.
func TestFingerprintDisambiguation(t *testing.T) {
	fs := ToFindings(load(t, "clang.sarif"), Options{RepoRoot: "testdata/src"})
	seen := map[string]bool{}
	for _, f := range fs {
		if seen[f.Fingerprint] {
			t.Errorf("повтор отпечатка %s", f.Fingerprint)
		}
		seen[f.Fingerprint] = true
	}
}

func TestCWEFormats(t *testing.T) {
	run := &Run{Tool: Tool{Driver: Driver{Rules: []Rule{
		{ID: "codeql", Properties: map[string]any{"tags": []any{"security", "external/cwe/cwe-078"}}},
		{ID: "semgrep", Properties: map[string]any{"tags": []any{"CWE-89: SQL Injection"}}},
		{ID: "plain", Properties: map[string]any{"cwe": "CWE-476"}},
		{ID: "none"},
	}}}}
	for id, want := range map[string]string{"codeql": "CWE-78", "semgrep": "CWE-89", "plain": "CWE-476", "none": ""} {
		if got := run.CWE(&Result{RuleID: id}); got != want {
			t.Errorf("%s: CWE = %q, ожидалось %q", id, got, want)
		}
	}
}

func TestRelPath(t *testing.T) {
	cases := []struct{ uri, root, want string }{
		{"file:///repo/src/a.c", "/repo", "src/a.c"},
		{"file:///repo/dir%20x/a.c", "/repo/", "dir x/a.c"},
		{"/tmp/ws/123/main.go", "/tmp/ws/123", "main.go"},
		{"src/a.c", "", "src/a.c"},
		{"./src/a.c", "", "src/a.c"},
	}
	for _, c := range cases {
		if got := RelPath(c.uri, c.root); got != c.want {
			t.Errorf("RelPath(%q, %q) = %q, ожидалось %q", c.uri, c.root, got, c.want)
		}
	}
}

// SARIF получен на другой машине (пути /repo/...), исходники лежат в другом
// месте: путь сопоставляется по окончанию, отпечаток строится по коду.
func TestForeignAbsolutePaths(t *testing.T) {
	src, err := filepath.Abs("testdata/src")
	if err != nil {
		t.Fatal(err)
	}
	fs := ToFindings(load(t, "clang.sarif"), Options{SourceDir: src})
	withSrc := ToFindings(load(t, "clang.sarif"), Options{RepoRoot: "/repo", SourceDir: src})
	for i := range fs {
		if fs[i].FilePath != "cmd.c" {
			t.Errorf("путь %q не сопоставлен с рабочей копией", fs[i].FilePath)
		}
		if fs[i].Fingerprint != withSrc[i].Fingerprint {
			t.Errorf("отпечаток зависит от способа сопоставления пути")
		}
	}
}

// Строки кода для модели должны совпадать с тем, как их строит
// experiments/juliet/label.py при подготовке обучающего набора.
// testdata/strip_expected.json получен функциями label.py.
func TestStripCodeParityWithLabelPy(t *testing.T) {
	raw, err := os.ReadFile("testdata/strip_expected.json")
	if err != nil {
		t.Fatal(err)
	}
	var exp map[string]map[string]string
	if err := json.Unmarshal(raw, &exp); err != nil {
		t.Fatal(err)
	}
	src := newSourceCache("testdata/src")
	for n, want := range exp["cmd.c"] {
		line, _ := strconv.Atoi(n)
		got, _ := src.line("cmd.c", line)
		if StripCode(got) != want {
			t.Errorf("cmd.c:%d: %q, label.py: %q", line, StripCode(got), want)
		}
	}
	for in, want := range exp["extra"] {
		if got := StripCode(in); got != want {
			t.Errorf("StripCode(%q) = %q, label.py: %q", in, got, want)
		}
	}
}

func TestCodeContext(t *testing.T) {
	fs := ToFindings(load(t, "clang.sarif"), Options{RepoRoot: "/repo", SourceDir: "testdata/src"})
	f := fs[0] // taint: system(cmd) в run_from_env
	if f.CodeLine != "system(cmd);" {
		t.Errorf("CodeLine = %q", f.CodeLine)
	}
	if f.FlowLines == 0 || f.FlowLines > len(f.DataFlow) {
		t.Errorf("FlowLines = %d при %d шагах", f.FlowLines, len(f.DataFlow))
	}
	if !strings.Contains(f.FlowCode, "getenv") || !strings.HasSuffix(f.FlowCode, "system(cmd);") {
		t.Errorf("FlowCode = %q", f.FlowCode)
	}
	// окрестность: ContextLines строк до и после, номер строки предупреждения внутри
	if len(f.CodeContext) == 0 || f.CodeContext[0].N != f.Line-ContextLines ||
		f.CodeContext[ContextLines].N != f.Line || !strings.Contains(f.CodeContext[ContextLines].Text, "system(cmd)") {
		t.Errorf("CodeContext = %+v", f.CodeContext)
	}
	if f.DataFlow[0].Code == "" {
		t.Errorf("у шага пути нет строки кода: %+v", f.DataFlow[0])
	}
}
