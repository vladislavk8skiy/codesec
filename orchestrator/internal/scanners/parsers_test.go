package scanners

import (
	"os"
	"testing"

	"codesec-monitor/internal/domain"
)

// testdata/gitleaks_output.json — реальный отчёт gitleaks.

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("не удалось прочитать фикстуру %s: %v", name, err)
	}
	return data
}

// Semgrep теперь разбирается через общий путь SARIF; подробные тесты
// разбора — в пакете sarif. Здесь проверяется адаптер целиком на реальном
// SARIF-выводе semgrep 1.177.0 (../sarif/testdata/semgrep.sarif).
func TestFromSARIFSemgrep(t *testing.T) {
	raw, err := os.ReadFile("../sarif/testdata/semgrep.sarif")
	if err != nil {
		t.Fatal(err)
	}
	findings, err := FromSARIF(raw, "scan-1", "", "")
	if err != nil {
		t.Fatalf("FromSARIF: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("ожидалась хотя бы одна находка")
	}
	for _, f := range findings {
		if f.Type != domain.FindingTypeSAST || f.ScanID != "scan-1" {
			t.Errorf("находка %+v: неверный тип или scan_id", f)
		}
		if f.Analyzer == "" || f.Fingerprint == "" {
			t.Errorf("находка без анализатора или отпечатка: %+v", f)
		}
	}
}

func TestParseGitleaksOutput(t *testing.T) {
	raw := readFixture(t, "gitleaks_output.json")

	findings, err := parseGitleaksOutput(raw, "scan-3", "/tmp/demo-repo")
	if err != nil {
		t.Fatalf("parseGitleaksOutput: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("ожидалась 1 находка, получено %d", len(findings))
	}

	f := findings[0]
	if f.Type != domain.FindingTypeSecret {
		t.Errorf("Type = %s, ожидалось SECRET", f.Type)
	}
	if f.RuleID != "aws-access-token" {
		t.Errorf("RuleID = %s, ожидалось aws-access-token", f.RuleID)
	}
	if f.Analyzer != "gitleaks" || f.Fingerprint == "" {
		t.Errorf("анализатор %q, отпечаток %q", f.Analyzer, f.Fingerprint)
	}
}

func TestParseGitleaksOutput_Empty(t *testing.T) {
	findings, err := parseGitleaksOutput([]byte("null"), "scan-4", "/tmp/demo-repo")
	if err != nil {
		t.Fatalf("parseGitleaksOutput на пустом отчёте: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("ожидалось 0 находок, получено %d", len(findings))
	}
}
