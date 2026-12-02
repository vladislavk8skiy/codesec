package ui

import (
	"bytes"
	"math/rand"
	"os"
	"testing"
	"time"

	"codesec-monitor/internal/db"
	"codesec-monitor/internal/domain"
)

// TestAnalyticsPreview отрисовывает страницу на синтетических данных (без БД);
// при ANALYTICS_PREVIEW=<файл> сохраняет HTML для просмотра.
func TestAnalyticsPreview(t *testing.T) {
	h, err := New(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rnd := rand.New(rand.NewSource(1))
	var stats []db.ScanStats
	start := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)
	labeled := 0
	for i := 0; i < 24; i++ {
		total := 89 + i/3 + rnd.Intn(3)
		un := 1 + rnd.Intn(3)
		labeled = min(total-un-2, labeled+6+rnd.Intn(8))
		tp, wf := labeled/9, labeled/40
		fp := labeled - tp - wf
		inh := 0
		if i > 0 {
			inh = labeled - 6
		}
		stats = append(stats, db.ScanStats{ScanID: "s", StartedAt: start.Add(time.Duration(i) * 36 * time.Hour), Status: domain.ScanStatusCompleted,
			Total: total, True: tp, False: fp, WontFix: wf, Uncertain: un, Unlabeled: total - labeled - un, Inherited: max(inh, 0),
			Scored: total - 4, SuggestFP: (total - labeled) * 2 / 3})
	}
	data := map[string]any{"Projects": []db.ProjectSummary{{RepoURL: "https://gitlab.example/team/nginx"}}, "Repo": "https://gitlab.example/team/nginx", "Stats": stats}
	labels := make([]string, len(stats))
	col := func(f func(db.ScanStats) int) []int {
		out := make([]int, len(stats))
		for i, s := range stats {
			out[i] = f(s)
		}
		return out
	}
	for i, s := range stats {
		labels[i] = s.StartedAt.Format("02.01")
	}
	last := stats[len(stats)-1]
	data["Last"], data["Decided"] = last, last.True+last.False+last.WontFix
	data["Analyzers"] = bars([]db.CountRow{{Name: "clang", Count: 97, Mode: "llm:Qwen/Qwen3.8-27B#llm-triage-v1+warning-triage/2/warm"}, {Name: "semgrep", Count: 31, Mode: "warning-triage/2/cold"}, {Name: "gitleaks", Count: 4}})
	data["Rules"] = bars([]db.CountRow{{Name: "clang · core.NullDereference", Count: 41}, {Name: "clang · alpha.security.ArrayBoundV2", Count: 29}, {Name: "semgrep · c.lang.security.insecure-use-memset", Count: 12}, {Name: "clang · unix.Malloc", Count: 9}})
	data["ChartFindings"] = lineChart(labels, []chartSeries{{"Всего предупреждений", "s1", col(func(s db.ScanStats) int { return s.Total })}, {"Без решения", "s2", col(func(s db.ScanStats) int { return s.Unlabeled })}}, 240, "x")
	data["ChartDecisions"] = stackedBars(labels, []chartSeries{{"Истинные", "s2", col(func(s db.ScanStats) int { return s.True })}, {"Не требуют исправлений", "s4", col(func(s db.ScanStats) int { return s.WontFix })}, {"Недостаточно оснований", "s5", col(func(s db.ScanStats) int { return s.Uncertain })}, {"Ложные", "s3", col(func(s db.ScanStats) int { return s.False })}, {"Без ответа", "sn", col(func(s db.ScanStats) int { return s.Unlabeled })}}, 240, "x")
	data["ChartTransfer"] = lineChart(labels, []chartSeries{{"Перенесено", "s1", col(func(s db.ScanStats) int { return s.Inherited })}, {"Решено вручную", "s3", col(func(s db.ScanStats) int { return s.True + s.False + s.WontFix + s.Uncertain - s.Inherited })}}, 200, "x")
	data["ChartModel"] = lineChart(labels, []chartSeries{{"Оценено моделью", "s1", col(func(s db.ScanStats) int { return s.Scored })}, {"Вероятно ложные", "s2", col(func(s db.ScanStats) int { return s.SuggestFP })}}, 200, "x")
	var b bytes.Buffer
	if err := h.pages["analytics"].ExecuteTemplate(&b, "layout", data); err != nil {
		t.Fatal(err)
	}
	if p := os.Getenv("ANALYTICS_PREVIEW"); p != "" {
		_ = os.WriteFile(p, b.Bytes(), 0o644)
	}
}
