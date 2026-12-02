package scanners

import (
	"strings"
	"testing"

	"codesec-monitor/internal/domain"
)

func TestMaskSecretFinding(t *testing.T) {
	secret := "AKIAIOSFODNN7EXAMPLE"
	line := `	aws_key := "` + secret + `"`
	f := domain.Finding{
		Line: 10, Column: strings.Index(line, secret) + 1,
		CodeLine:    strings.TrimSpace(line),
		CodeContext: []domain.SourceLine{{N: 9, Text: "func f() {"}, {N: 10, Text: line}, {N: 11, Text: "}"}},
		DataFlow:    []domain.FlowStep{{Line: 10, Code: line}},
		FlowCode:    line, FunctionContext: "func f() {\n" + line + "\n}", FunctionName: "f",
	}
	maskSecretFinding(&f)
	all := f.CodeLine + f.FlowCode + f.FunctionContext + f.DataFlow[0].Code
	for _, l := range f.CodeContext {
		all += l.Text
	}
	if strings.Contains(all, secret) || strings.Contains(all, secret[4:12]) {
		t.Fatalf("значение секрета осталось: %q", all)
	}
	if got := f.CodeContext[1].Text; !strings.HasPrefix(got, `	aws_key := "AKIA`) || !strings.Contains(got, secretMask) {
		t.Fatalf("строка с секретом: %q", got)
	}
	if f.CodeContext[0].Text != "func f() {" || f.CodeContext[2].Text != "}" {
		t.Fatalf("соседние строки изменены: %+v", f.CodeContext)
	}
}

func TestMaskSecretLineUnicodeAndShort(t *testing.T) {
	if got := maskSecretLine("пароль=секрет123", 1); strings.Contains(got, "секрет123") {
		t.Fatalf("%q", got)
	}
	if got := maskSecretLine("ab", 1); got != secretMask {
		t.Fatalf("%q", got)
	}
	if got := maskSecretLine("x", 99); strings.Contains(got, "x") {
		t.Fatalf("%q", got)
	}
}
