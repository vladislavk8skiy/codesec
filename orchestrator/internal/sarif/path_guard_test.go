package sarif

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Пути из SARIF недоверенные: модуль не должен читать файлы вне рабочей копии
// ни по «..», ни по абсолютному пути, ни через символическую ссылку, ни по
// RepoRoot, пришедшему в запросе импорта (аудит A-01).
func TestSourceReadsStayInsideWorkingCopy(t *testing.T) {
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(base, "secret.txt")
	if err := os.WriteFile(secret, []byte("PASSWORD=hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "src", "a.c"), []byte("int x = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(repo, "src", "link.c")); err != nil {
		t.Fatal(err)
	}
	c := newSourceCache(repo)
	for _, rel := range []string{"../secret.txt", "src/../../secret.txt", secret, "src/link.c"} {
		if line, ok := c.line(rel, 1); ok || strings.Contains(line, "hunter2") {
			t.Fatalf("%q: прочитан файл вне рабочей копии: %q", rel, line)
		}
	}
	if line, ok := c.line("src/a.c", 1); !ok || line != "int x = 1;" {
		t.Fatalf("файл рабочей копии не прочитан: %q %v", line, ok)
	}
	if r := c.resolve("/x/../../" + strings.TrimPrefix(secret, "/")); r != "/x/../../"+strings.TrimPrefix(secret, "/") {
		t.Fatalf("resolve вышел за пределы рабочей копии: %q", r)
	}

	// Импорт без рабочей копии: RepoRoot из запроса не становится корнем чтения.
	log, err := Parse([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[]}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"secret.txt"},"region":{"startLine":1}}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	fs := ToFindings(log, Options{ScanID: "s", RepoRoot: base})
	if len(fs) != 1 || strings.Contains(fs[0].CodeLine, "hunter2") || len(fs[0].CodeContext) != 0 {
		t.Fatalf("прочитан файл по RepoRoot из запроса: %+v", fs)
	}
}
