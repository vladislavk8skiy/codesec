package sarif

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cSample = `#include <stdlib.h>
#define CHECK(p) do { \
    if (!(p)) abort(); \
} while (0)

struct item {
    int v;
};

static int helper(int x)
{
    /* { not a block } */
    return x + 1;
}

static int
target(struct item *it,
       int n)
{
    const char *s = "} {";
    CHECK(it);
    if (n > 0) {
        it->v = helper(n);
    }
    return it->v;
}

int other(void) { return 0; }
`

func writeTmp(t *testing.T, name, text string) *sourceCache {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return newSourceCache(dir)
}

func TestFunctionContextC(t *testing.T) {
	c := writeTmp(t, "a.c", cSample)
	name, body, callees := c.functionContext("a.c", 23, "C") // it->v = helper(n);
	if name != "target" {
		t.Fatalf("name = %q", name)
	}
	if !strings.HasPrefix(body, "static int\ntarget(") || !strings.HasSuffix(body, "}") {
		t.Fatalf("body boundaries:\n%s", body)
	}
	if strings.Contains(body, "other(void)") || strings.Contains(body, "helper(int x)") {
		t.Fatalf("body leaks neighbours:\n%s", body)
	}
	got := map[string]string{}
	for _, cd := range callees {
		got[cd.Name] = cd.Kind
	}
	if got["helper"] != "function" || got["CHECK"] != "macro" {
		t.Fatalf("callees = %v", got)
	}
	for _, cd := range callees {
		if cd.Name == "helper" && !strings.Contains(cd.Code, "return x + 1;") {
			t.Fatalf("helper code:\n%s", cd.Code)
		}
		if cd.Name == "CHECK" && !strings.Contains(cd.Code, "while (0)") {
			t.Fatalf("macro continuation lost:\n%s", cd.Code)
		}
	}
}

func TestFunctionContextOutsideFunction(t *testing.T) {
	c := writeTmp(t, "a.c", cSample)
	if name, body, _ := c.functionContext("a.c", 7, "C"); name != "" || body != "" { // поле struct
		t.Fatalf("struct treated as function: %q", name)
	}
	if name, _, _ := c.functionContext("a.c", 28, "C"); name != "other" { // однострочная функция
		t.Fatalf("one-line function: %q", name)
	}
}

func TestFunctionContextGoMethodAndLanguages(t *testing.T) {
	src := "package p\n\nfunc (r *T) Run(x int) error {\n\treturn r.do(x)\n}\n"
	c := writeTmp(t, "a.go", src)
	if name, _, _ := c.functionContext("a.go", 4, "Go"); name != "Run" {
		t.Fatalf("go method name = %q", name)
	}
	py := writeTmp(t, "a.py", "def f():\n    return 1\n")
	if name, body, _ := py.functionContext("a.py", 2, "Python"); name != "" || body != "" {
		t.Fatal("python must not get brace-based context")
	}
}

func TestFunctionContextTruncation(t *testing.T) {
	var b strings.Builder
	b.WriteString("void big(void)\n{\n")
	for i := 0; i < FunctionContextMaxLines+50; i++ {
		b.WriteString("    x++;\n")
	}
	b.WriteString("}\n")
	c := writeTmp(t, "b.c", b.String())
	_, body, _ := c.functionContext("b.c", 10, "C")
	if n := strings.Count(body, "\n") + 1; n > FunctionContextMaxLines+1 || !strings.HasSuffix(body, "truncated ... */") {
		t.Fatalf("truncation failed: %d lines", n)
	}
}
