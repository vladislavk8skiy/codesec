// Package ui — интерфейс эксперта: проекты и сроки ГОСТ, запуски,
// предупреждения с оценкой модели, карточка предупреждения с кодом и путём
// данных, разметка (п. 5.5 ГОСТ Р 71207-2024), сравнение запусков (п. 8.9).
// Серверные шаблоны html/template; частичные обновления — htmx (встроен в
// бинарник, внешние ресурсы не загружаются). static/htmx-2.0.4.min.js —
// пакет npm htmx.org@2.0.4, лицензия 0BSD, sha256
// e209dda5c8235479f3166defc7750e1dbcd5a5c1808b7792fc2e6733768fb447.
package ui

import (
	"context"

	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"codesec-monitor/internal/calibration"
	"codesec-monitor/internal/compare"
	"codesec-monitor/internal/db"
	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/operations"
)

//go:embed templates/*.html
var templatesFS embed.FS

//go:embed static/*
var staticFS embed.FS

// Сроки просмотра предупреждений, п. 5.8 ГОСТ Р 71207-2024 («следует»).
const (
	reviewDaysFull    = 10 // анализ ПО целиком
	fixDaysAfterLabel = 10 // п. 5.9: исправить или запланировать после разметки
)

type Handler struct {
	repo  *db.Repository
	orch  operations.Service
	pages map[string]*template.Template
	now   func() time.Time
}

func New(repo *db.Repository, orch operations.Service) (*Handler, error) {
	h := &Handler{repo: repo, orch: orch, pages: map[string]*template.Template{}, now: time.Now}
	for _, page := range []string{"projects", "project", "scan", "finding", "diff", "message", "analytics"} {
		t, err := template.New(page).Funcs(funcs).ParseFS(templatesFS, "templates/layout.html", "templates/partials.html", "templates/"+page+".html")
		if err != nil {
			return nil, fmt.Errorf("шаблон %s: %w", page, err)
		}
		h.pages[page] = t
	}
	return h, nil
}

// Register добавляет маршруты интерфейса в mux.
func (h *Handler) Register(mux *http.ServeMux) {
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /ui/static/", http.StripPrefix("/ui/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ui/", http.StatusFound) })
	mux.HandleFunc("GET /ui/{$}", h.projects)
	mux.HandleFunc("GET /ui/project", h.project)
	mux.HandleFunc("GET /ui/analytics", h.analytics)
	mux.HandleFunc("POST /ui/scans", h.startScan)
	mux.HandleFunc("POST /ui/imports", h.importSARIF)
	mux.HandleFunc("GET /ui/scans/{id}", h.scan)
	mux.HandleFunc("GET /ui/scans/{id}/status", h.scanStatus)
	mux.HandleFunc("GET /ui/scans/{base}/diff/{head}", h.diff)
	mux.HandleFunc("GET /ui/findings/{id}", h.finding)
	mux.HandleFunc("POST /ui/findings/{id}/label", h.setLabel)
}

// ---------- страницы ----------

type projectView struct {
	db.ProjectSummary
	ReviewDue      time.Time // срок разметки последнего запуска (п. 5.8 б)
	ReviewLeft     int       // рабочих дней до срока; < 0 — просрочено
	DaysSinceFull  int       // рабочих дней с последнего полного анализа (п. 5.6)
	HasUnlabeled   bool
	ReviewOverdue  bool
	ReviewFinished bool
}

func (h *Handler) projects(w http.ResponseWriter, r *http.Request) {
	ps, err := h.repo.ListProjects(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	now := h.now()
	views := make([]projectView, 0, len(ps))
	for _, p := range ps {
		v := projectView{ProjectSummary: p, HasUnlabeled: p.LastUnlabeled > 0}
		base := p.LastScan.StartedAt
		if p.LastScan.FinishedAt != nil {
			base = *p.LastScan.FinishedAt
		}
		v.ReviewDue = addWorkdays(base, reviewDaysFull)
		if now.After(v.ReviewDue) {
			v.ReviewLeft = -workdaysBetween(v.ReviewDue, now)
		} else {
			v.ReviewLeft = workdaysBetween(now, v.ReviewDue)
		}
		v.ReviewOverdue = v.HasUnlabeled && now.After(v.ReviewDue)
		v.ReviewFinished = !v.HasUnlabeled
		v.DaysSinceFull = workdaysBetween(base, now)
		views = append(views, v)
	}
	h.render(w, "projects", map[string]any{"Projects": views, "ReviewDays": reviewDaysFull})
}

func (h *Handler) project(w http.ResponseWriter, r *http.Request) {
	repo := r.URL.Query().Get("repo")
	scans, err := h.repo.ListScans(r.Context(), repo)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(scans) == 0 {
		h.notFound(w, "проект не найден")
		return
	}
	// для каждого запуска — предыдущий завершённый (ссылка «сравнить»)
	prev := map[string]string{}
	var lastCompleted string
	for i := len(scans) - 1; i >= 0; i-- {
		s := scans[i]
		if lastCompleted != "" {
			prev[s.ID] = lastCompleted
		}
		if s.Status == domain.ScanStatusCompleted {
			lastCompleted = s.ID
		}
	}
	h.render(w, "project", map[string]any{"Repo": repo, "Scans": scans, "Prev": prev})
}

type scanFilter struct {
	Status, Analyzer, Suggestion string
}

func (f scanFilter) match(x domain.Finding) bool {
	switch f.Status {
	case "unlabeled":
		if x.Label != domain.LabelNone {
			return false
		}
	case "uncertain":
		if x.Label != domain.LabelUncertain {
			return false
		}
	case "pending":
		if x.Label.Resolved() {
			return false
		}
	case "labeled":
		if !x.Label.Resolved() {
			return false
		}
	}
	if f.Analyzer != "" && x.Analyzer != f.Analyzer {
		return false
	}
	switch f.Suggestion {
	case "false_positive", "true_positive":
		if string(x.MLSuggestion) != f.Suggestion {
			return false
		}
	case "none":
		if x.MLScored {
			return false
		}
	}
	return true
}

func (f scanFilter) Query(key, val string) template.URL {
	q := url.Values{}
	for k, v := range map[string]string{"status": f.Status, "analyzer": f.Analyzer, "ml": f.Suggestion} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if val == "" {
		q.Del(key)
	} else {
		q.Set(key, val)
	}
	if len(q) == 0 {
		return "?"
	}
	return template.URL("?" + q.Encode())
}

func (h *Handler) scan(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	scan, err := h.repo.GetScan(ctx, r.PathValue("id"))
	if err != nil {
		h.fail(w, err)
		return
	}
	if scan == nil {
		h.notFound(w, "запуск не найден")
		return
	}
	all, err := h.repo.ListFindings(ctx, scan.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	sum, err := h.repo.Summary(ctx, scan.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	prev, err := h.repo.PreviousScan(ctx, *scan)
	if err != nil {
		h.fail(w, err)
		return
	}
	triage, err := h.triageState(ctx, scan.RepoURL, all)
	if err != nil {
		h.fail(w, err)
		return
	}
	calibrationFirst(scan.RepoURL, all)
	q := r.URL.Query()
	f := scanFilter{Status: q.Get("status"), Analyzer: q.Get("analyzer"), Suggestion: q.Get("ml")}
	var shown []domain.Finding
	analyzers := map[string]int{}
	for _, x := range all {
		analyzers[x.Analyzer]++
		if f.match(x) {
			shown = append(shown, x)
		}
	}
	names := make([]string, 0, len(analyzers))
	for a := range analyzers {
		names = append(names, a)
	}
	sort.Strings(names)
	h.render(w, "scan", map[string]any{
		"Scan": scan, "Summary": sum, "Findings": shown, "TotalAll": len(all),
		"Filter": f, "Analyzers": names, "AnalyzerCounts": analyzers, "Prev": prev,
		"Running": scan.Status == domain.ScanStatusPending || scan.Status == domain.ScanStatusRunning,
		"Triage":  triage,
	})
}

// scanStatus — опрос статуса выполняющегося запуска (htmx); по завершении
// страница перезагружается.
func (h *Handler) scanStatus(w http.ResponseWriter, r *http.Request) {
	scan, err := h.repo.GetScan(r.Context(), r.PathValue("id"))
	if err != nil || scan == nil {
		h.fail(w, fmt.Errorf("запуск: %v", err))
		return
	}
	if scan.Status != domain.ScanStatusPending && scan.Status != domain.ScanStatusRunning {
		w.Header().Set("HX-Refresh", "true")
	}
	h.renderPartial(w, "scan", "scan-status", map[string]any{"Scan": scan})
}

func (h *Handler) finding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f, err := h.repo.GetFinding(ctx, r.PathValue("id"))
	if errors.Is(err, db.ErrNotFound) {
		h.notFound(w, "предупреждение не найдено")
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	scan, err := h.repo.GetScan(ctx, f.ScanID)
	if err != nil || scan == nil {
		h.fail(w, fmt.Errorf("запуск предупреждения: %v", err))
		return
	}
	var history []db.HistoryEntry
	if f.Fingerprint != "" {
		if history, err = h.repo.FingerprintHistory(ctx, scan.RepoURL, f.Fingerprint); err != nil {
			h.fail(w, err)
			return
		}
	}
	f.Calibration = calibration.In(scan.RepoURL, f.Fingerprint, calibration.Fraction())
	h.render(w, "finding", map[string]any{"F": f, "Scan": scan, "History": history})
}

func (h *Handler) diff(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	base, err := h.repo.GetScan(ctx, r.PathValue("base"))
	if err != nil || base == nil {
		h.notFound(w, "базовый запуск не найден")
		return
	}
	head, err := h.repo.GetScan(ctx, r.PathValue("head"))
	if err != nil || head == nil {
		h.notFound(w, "запуск не найден")
		return
	}
	bf, err := h.repo.ListFindings(ctx, base.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	hf, err := h.repo.ListFindings(ctx, head.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.render(w, "diff", map[string]any{"Base": base, "Head": head, "D": compare.Diff(bf, hf)})
}

// ---------- действия ----------

func (h *Handler) startScan(w http.ResponseWriter, r *http.Request) {
	repo := strings.TrimSpace(r.FormValue("repo_url"))
	if repo == "" {
		h.badRequest(w, "укажите адрес репозитория")
		return
	}
	id, err := h.orch.StartScan(r.Context(), repo, strings.TrimSpace(r.FormValue("commit_sha")))
	var invalid operations.InputError
	if errors.As(err, &invalid) {
		h.badRequest(w, invalid.Error())
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	http.Redirect(w, r, "/ui/scans/"+id, http.StatusSeeOther)
}

const maxSARIF = 64 << 20

func (h *Handler) importSARIF(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSARIF)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		h.badRequest(w, "не удалось прочитать форму: "+err.Error())
		return
	}
	repo := strings.TrimSpace(r.FormValue("repo_url"))
	file, _, err := r.FormFile("sarif")
	if repo == "" || err != nil {
		h.badRequest(w, "укажите репозиторий и файл SARIF")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		h.badRequest(w, err.Error())
		return
	}
	res, err := h.orch.ImportSARIF(r.Context(), repo, strings.TrimSpace(r.FormValue("commit_sha")),
		strings.TrimSpace(r.FormValue("src_root")), data)
	if err != nil {
		h.badRequest(w, "импорт SARIF: "+err.Error())
		return
	}
	http.Redirect(w, r, "/ui/scans/"+res.ScanID, http.StatusSeeOther)
}

// setLabel — разметка экспертом. Для htmx возвращает обновлённый фрагмент
// (строку таблицы или блок разметки карточки), иначе — переход назад.
func (h *Handler) setLabel(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	label := domain.Label(r.FormValue("label"))
	if !label.Valid() {
		h.badRequest(w, "недопустимая разметка")
		return
	}
	var comment *string
	if r.Form != nil {
		if values, ok := r.Form["comment"]; ok && len(values) > 0 {
			text := strings.TrimSpace(values[0])
			comment = &text
		}
	}
	err := h.repo.SetLabel(ctx, id, label, domain.LabelSourceManual, comment)
	if errors.Is(err, db.ErrNotFound) {
		h.notFound(w, "предупреждение не найдено")
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if r.Header.Get("HX-Request") != "true" {
		back := r.Referer()
		if back == "" {
			back = "/ui/findings/" + id
		}
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	f, err := h.repo.GetFinding(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		h.notFound(w, "предупреждение не найдено")
		return
	}
	if err != nil {
		h.fail(w, fmt.Errorf("предупреждение после разметки: %w", err))
		return
	}
	if r.FormValue("view") == "card" {
		h.renderPartial(w, "finding", "label-block", map[string]any{"F": f})
		return
	}
	if scan, err := h.repo.GetScan(ctx, f.ScanID); err == nil && scan != nil {
		f.Calibration = calibration.In(scan.RepoURL, f.Fingerprint, calibration.Fraction())
	}
	h.renderPartial(w, "scan", "finding-row", f)
}

// AnalyzerTriage — режим разметки для пары «проект — анализатор».
type AnalyzerTriage struct {
	Analyzer    string
	Mode        string // cold | warm | hot | "" (оценок нет)
	CalibTrue   int    // истинных в калибровочном префиксе (как в сервисе оценки)
	CalibInScan int    // калибровочных предупреждений в этом запуске
	Unlabeled   int    // из них без решения
}

// TriageState — режимы разметки проекта по анализаторам и ход прогрева.
type TriageState struct {
	Rows     []AnalyzerTriage
	Needed   int // n_min(α)
	Alpha    float64
	Fraction float64
}

// triageState отмечает калибровочные предупреждения запуска и считает ход прогрева по анализаторам.
func (h *Handler) triageState(ctx context.Context, repoURL string, all []domain.Finding) (TriageState, error) {
	st := TriageState{Alpha: calibration.Alpha(), Fraction: calibration.Fraction()}
	st.Needed = calibration.Needed(st.Alpha)
	rows := map[string]*AnalyzerTriage{}
	row := func(a string) *AnalyzerTriage {
		if rows[a] == nil {
			rows[a] = &AnalyzerTriage{Analyzer: a}
		}
		return rows[a]
	}
	for i := range all {
		x := row(all[i].Analyzer)
		all[i].Calibration = calibration.In(repoURL, all[i].Fingerprint, st.Fraction)
		if all[i].Calibration {
			x.CalibInScan++
			if all[i].Label == "" {
				x.Unlabeled++
			}
		}
		if x.Mode == "" && all[i].MLScored {
			x.Mode = calibration.Mode(all[i].ModelVersion)
		}
	}
	decisions, err := h.repo.FinalDecisions(ctx, repoURL)
	if err != nil {
		return st, err
	}
	// тот же префикс калибровочной выборки, что у сервиса оценки: совокупность пары —
	// предупреждения анализатора в запуске и отпечатки с окончательными решениями
	for analyzer, x := range rows {
		var population []string
		decided := map[string]bool{}
		for i := range all {
			if all[i].Analyzer == analyzer {
				population = append(population, all[i].Fingerprint)
			}
		}
		for fp, d := range decisions {
			if d.Analyzer == analyzer {
				population = append(population, fp)
				decided[fp] = d.True
			}
		}
		x.CalibTrue = calibration.PrefixTrues(repoURL, st.Fraction, population, decided)
	}
	for _, x := range rows {
		st.Rows = append(st.Rows, *x)
	}
	sort.Slice(st.Rows, func(i, j int) bool { return st.Rows[i].Analyzer < st.Rows[j].Analyzer })
	return st, nil
}

// ---------- вывод ----------

func (h *Handler) render(w http.ResponseWriter, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Страницы отражают текущие решения эксперта: при возврате кнопкой «Назад»
	// браузер должен запросить их заново, а не показать сохранённую копию.
	w.Header().Set("Cache-Control", "no-store")
	if err := h.pages[page].ExecuteTemplate(w, "layout", data); err != nil {
		log.Printf("ui: шаблон %s: %v", page, err)
	}
}

func (h *Handler) renderPartial(w http.ResponseWriter, page, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := h.pages[page].ExecuteTemplate(w, name, data); err != nil {
		log.Printf("ui: фрагмент %s/%s: %v", page, name, err)
	}
}

func (h *Handler) message(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := h.pages["message"].ExecuteTemplate(w, "layout", map[string]any{"Code": code, "Message": msg}); err != nil {
		log.Printf("ui: сообщение: %v", err)
	}
}

func (h *Handler) fail(w http.ResponseWriter, err error) {
	log.Printf("ui: %v", err)
	h.message(w, http.StatusInternalServerError, "Внутренняя ошибка: "+err.Error())
}
func (h *Handler) notFound(w http.ResponseWriter, msg string) { h.message(w, http.StatusNotFound, msg) }
func (h *Handler) badRequest(w http.ResponseWriter, msg string) {
	h.message(w, http.StatusBadRequest, msg)
}

// calibrationFirst ставит в начало списка калибровочные предупреждения без
// решения в порядке u = calibration.U, не зависящем от оценок моделей.
// Гарантия порога проекта требует, чтобы размеченная часть калибровочной
// выборки не отбиралась по оценке модели; ML-сервис учитывает только префикс
// калибровочной выборки в этом же порядке, размеченный без пропусков.
// Остальные предупреждения сохраняют прежний порядок (по оценке модели).
func calibrationFirst(repoURL string, all []domain.Finding) {
	pending := func(f domain.Finding) bool {
		switch f.Label {
		case domain.LabelTruePositive, domain.LabelFalsePositive, domain.LabelWontFix:
			return false
		}
		return f.Calibration
	}
	sort.SliceStable(all, func(i, j int) bool {
		pi, pj := pending(all[i]), pending(all[j])
		if pi != pj {
			return pi
		}
		if pi {
			return calibration.U(repoURL, all[i].Fingerprint) < calibration.U(repoURL, all[j].Fingerprint)
		}
		return false
	})
}
