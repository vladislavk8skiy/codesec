package scanners

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Запуск настоящего clang на testdata/src пакета sarif.
func TestClangScanner(t *testing.T) {
	if _, err := exec.LookPath("clang"); err != nil {
		t.Skip("clang не установлен")
	}
	root, err := filepath.Abs("../sarif/testdata/src")
	if err != nil {
		t.Fatal(err)
	}
	fs, err := NewClangScanner("alpha.security.taint.TaintPropagation").Scan(context.Background(), "s", root)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]int{}
	for _, f := range fs {
		rules[f.RuleID]++
		if f.Analyzer != "clang" || f.FilePath != "cmd.c" || f.Language != "C" || f.Fingerprint == "" || f.CodeLine == "" {
			t.Errorf("предупреждение: %+v", f)
		}
	}
	if rules["alpha.security.taint.TaintPropagation"] < 2 || rules["core.NullDereference"] != 1 {
		t.Errorf("правила: %v", rules)
	}
}

// Предупреждение в заголовке, включённом в два файла .c, должно остаться одно.
func TestClangScannerDedupHeaders(t *testing.T) {
	if _, err := exec.LookPath("clang"); err != nil {
		t.Skip("clang не установлен")
	}
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("h.h", "static inline int deref(int *p) { int *q = 0; if (p) return *p; return *q; }\n")
	write("a.c", "#include \"h.h\"\nint a(int *p) { return deref(p); }\n")
	write("b.c", "#include \"h.h\"\nint b(int *p) { return deref(p); }\n")
	fs, err := NewClangScanner("").Scan(context.Background(), "s", dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range fs {
		if f.FilePath == "h.h" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("предупреждений в h.h: %d, ожидалось 1 (%+v)", n, fs)
	}
}
