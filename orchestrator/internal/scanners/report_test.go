package scanners

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNativeClangReportAndCoverage(t *testing.T) {
	if _, err := exec.LookPath("clang"); err != nil {
		t.Skip("real clang executable required")
	}
	root, err := filepath.Abs("../sarif/testdata/src")
	if err != nil {
		t.Fatal(err)
	}
	report, err := ExecuteReport(context.Background(), "clang", "report-test", root, "", "")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := parseNative(report.SARIF)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Runs) == 0 {
		t.Fatal("native runs missing")
	}
	if !report.Coverage.Known || report.Coverage.Eligible == 0 || report.Coverage.Succeeded != report.Coverage.Eligible || report.Coverage.Failed != 0 {
		t.Fatalf("unexpected real compilation coverage: %+v %s", report.Coverage, report.Error)
	}
	if len(report.Findings) == 0 {
		t.Fatal("known warnings in checked-in source fixture disappeared")
	}
}

func TestNativeSemgrepReport(t *testing.T) {
	if _, err := exec.LookPath("semgrep"); err != nil {
		t.Skip("real semgrep executable required")
	}
	root, err := filepath.Abs("../sarif/testdata/src")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := filepath.Abs("../../rules/semgrep/custom-rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	report, err := ExecuteReport(context.Background(), "semgrep", "report-test", root, rules, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = parseNative(report.SARIF); err != nil {
		t.Fatal(err)
	}
	if report.Coverage.Known {
		t.Fatal("unsupported semgrep coverage was invented")
	}
}

func TestNativeGitleaksEmptyFindingsAreArray(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("real gitleaks executable required")
	}
	root, err := filepath.Abs("../sarif/testdata/src")
	if err != nil {
		t.Fatal(err)
	}
	report, err := ExecuteReport(context.Background(), "gitleaks", "report-test", root, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = parseNative(report.SARIF); err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("checked-in code unexpectedly contains detected secrets: %d", len(report.Findings))
	}
	raw, err := json.Marshal(report.Findings)
	if err != nil || string(raw) != "[]" {
		t.Fatalf("empty findings serialization: %s %v", raw, err)
	}
}
