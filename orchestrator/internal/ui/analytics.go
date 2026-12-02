package ui

import (
	"html/template"
	"net/http"

	"codesec-monitor/internal/calibration"
	"codesec-monitor/internal/db"
)

// analyticsScans — сколько последних запусков показывается на графиках.
const analyticsScans = 30

type barRow struct {
	Name  string
	Count int
	Width float64
	Mode  string
}

func bars(rows []db.CountRow) []barRow {
	top := 0
	for _, r := range rows {
		top = max(top, r.Count)
	}
	out := make([]barRow, 0, len(rows))
	for _, r := range rows {
		w := 0.0
		if top > 0 {
			w = float64(r.Count) * 100 / float64(top)
		}
		out = append(out, barRow{Name: r.Name, Count: r.Count, Width: w, Mode: calibration.Mode(r.Mode)})
	}
	return out
}

// analytics — графики по репозиторию: динамика предупреждений, решений эксперта,
// переноса разметки и подсказок модели по последним запускам; состав последнего запуска.
func (h *Handler) analytics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	projects, err := h.repo.ListProjects(ctx)
	if err != nil {
		h.fail(w, err)
		return
	}
	repo := r.URL.Query().Get("repo")
	if repo == "" && len(projects) > 0 {
		repo = projects[0].RepoURL
	}
	data := map[string]any{"Projects": projects, "Repo": repo}
	if repo == "" {
		h.render(w, "analytics", data)
		return
	}
	stats, analyzers, rules, err := h.repo.RepoAnalytics(ctx, repo, analyticsScans)
	if err != nil {
		h.fail(w, err)
		return
	}
	data["Stats"] = stats
	if len(stats) == 0 {
		h.render(w, "analytics", data)
		return
	}
	labels := make([]string, len(stats))
	col := func(f func(db.ScanStats) int) []int {
		out := make([]int, len(stats))
		for i, s := range stats {
			out[i] = f(s)
		}
		return out
	}
	for i, s := range stats {
		labels[i] = s.StartedAt.In(msk).Format("02.01")
	}
	last := stats[len(stats)-1]
	decided := last.True + last.False + last.WontFix
	data["Last"] = last
	data["Decided"] = decided
	data["Analyzers"] = bars(analyzers)
	data["Rules"] = bars(rules)
	data["Labels"] = labels
	data["ChartFindings"] = lineChart(labels, []chartSeries{
		{"Всего предупреждений", "s1", col(func(s db.ScanStats) int { return s.Total })},
		{"Без решения", "s2", col(func(s db.ScanStats) int { return s.Unlabeled })},
	}, 240, "Число предупреждений и предупреждений без решения по запускам")
	data["ChartDecisions"] = stackedBars(labels, []chartSeries{
		{"Истинные", "s2", col(func(s db.ScanStats) int { return s.True })},
		{"Не требуют исправлений", "s4", col(func(s db.ScanStats) int { return s.WontFix })},
		{"Недостаточно оснований", "s5", col(func(s db.ScanStats) int { return s.Uncertain })},
		{"Ложные", "s3", col(func(s db.ScanStats) int { return s.False })},
		{"Без ответа", "sn", col(func(s db.ScanStats) int { return s.Unlabeled })},
	}, 240, "Решения эксперта по запускам")
	data["ChartTransfer"] = lineChart(labels, []chartSeries{
		{"Перенесено", "s1", col(func(s db.ScanStats) int { return s.Inherited })},
		{"Решено вручную", "s3", col(func(s db.ScanStats) int { return s.True + s.False + s.WontFix + s.Uncertain - s.Inherited })},
	}, 200, "Решения, перенесённые по отпечатку, и принятые вручную по запускам")
	data["ChartModel"] = lineChart(labels, []chartSeries{
		{"Оценено моделью", "s1", col(func(s db.ScanStats) int { return s.Scored })},
		{"Вероятно ложные", "s2", col(func(s db.ScanStats) int { return s.SuggestFP })},
	}, 200, "Предупреждения, оценённые моделью, и подсказки «вероятно ложное» по запускам")
	h.render(w, "analytics", data)
}

var _ template.HTML // графики передаются в шаблон как template.HTML
