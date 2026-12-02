package expert

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"codesec-monitor/internal/events"
)

func sampleSnapshot() ReportSnapshot {
	from := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	return ReportSnapshot{ID: "6f1c2a9e-0000-4000-8000-000000000001", RepoURL: "https://gitlab.example/team/nginx",
		From: &from, CreatedAt: time.Date(2026, 11, 8, 20, 30, 0, 0, time.UTC),
		Checks: 30, Completed: 28, Partial: 2, Failed: 0, Findings: 2813, True: 41, False: 302, WontFix: 6, Uncertain: 9, Unlabeled: 2455,
		MLScored: 2600, MLSuggestedFalse: 1700, MLCompared: 300, MLAgreed: 262,
		Coverage: []CoverageRow{
			{ScanID: "a1b2c3d4e5f6", Analyzer: "clang", Status: "COMPLETED", Coverage: events.Coverage{Unit: "C translation units", Eligible: 272, Attempted: 272, Succeeded: 232, Failed: 40, Known: true}},
			{ScanID: "a1b2c3d4e5f6", Analyzer: "semgrep", Status: "PARTIAL"},
		},
		Models: []string{"llm:Qwen/Qwen3.8-27B#llm-triage-v1+warning-triage/2/cold", "warning-triage/2/warm"}}
}

func TestReportTemplatesRender(t *testing.T) {
	var b bytes.Buffer
	if err := businessTemplate.Execute(&b, sampleSnapshot()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Отчёт мониторинга защищённости", "12,4 %", "232 из 272", "частично", "Документ"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("отчёт: нет %q", want)
		}
	}
	if strings.Contains(b.String(), "<link") || strings.Contains(b.String(), "<script") {
		t.Error("документ отчёта должен быть самостоятельным")
	}
	if p := os.Getenv("REPORT_PREVIEW_DIR"); p != "" {
		_ = os.WriteFile(p+"/business-report.html", b.Bytes(), 0o644)
	}
	from := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	var nilTime *time.Time
	list := map[string]any{"Repos": []string{"https://gitlab.example/team/nginx"}, "Reports": []any{
		map[string]any{"id": "x", "repo_url": "https://gitlab.example/team/nginx", "created_at": time.Now(), "url": "/reports/x", "data_url": "/reports/x/data", "from": &from, "to": nilTime},
		map[string]any{"id": "y", "repo_url": "", "created_at": time.Now(), "url": "/reports/y", "data_url": "/reports/y/data", "from": nilTime, "to": nilTime}}}
	b.Reset()
	if err := reportListTemplate.Execute(&b, list); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Сформировать отчёт", "все проекты", "с начала", "01.10.2026"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("список: нет %q", want)
		}
	}
	if p := os.Getenv("REPORT_PREVIEW_DIR"); p != "" {
		_ = os.WriteFile(p+"/reports-list.html", b.Bytes(), 0o644)
	}
	res := events.AnalysisResult{Scan: events.ScanRequest{ScanID: "s1", RepoURL: "https://gitlab.example/team/nginx", CommitSHA: "abc123"}, Status: "PARTIAL",
		Results: []events.AnalyzerResult{}}
	b.Reset()
	if err := analyzerListTemplate.Execute(&b, res); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Результаты анализаторов") {
		t.Error("страница анализаторов не отрисована")
	}
}
