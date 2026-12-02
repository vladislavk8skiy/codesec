// Package api — REST API модуля: запуск анализа, импорт SARIF, предупреждения
// с оценкой модели, разметка, сравнение запусков.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"codesec-monitor/internal/compare"
	"codesec-monitor/internal/db"
	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/mlclient"
	"codesec-monitor/internal/operations"
)

type Server struct {
	orch   operations.Service
	repo   *db.Repository
	ml     *mlclient.Client
	mux    *http.ServeMux
	health http.HandlerFunc
}

func NewServer(orch operations.Service, repo *db.Repository, ml *mlclient.Client) *Server {
	s := &Server{orch: orch, repo: repo, ml: ml, mux: http.NewServeMux()}
	s.routes()
	return s
}

// Mux — маршрутизатор API; через него подключается интерфейс эксперта.
func (s *Server) SetHealthHandler(h http.HandlerFunc) { s.health = h }

func (s *Server) Mux() *http.ServeMux { return s.mux }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("POST /scans", s.handleCreateScan)
	s.mux.HandleFunc("GET /scans/{id}", s.handleGetScan)
	s.mux.HandleFunc("GET /scans/{id}/findings", s.handleFindings)
	s.mux.HandleFunc("POST /sarif-imports", s.handleImportSARIF)
	s.mux.HandleFunc("PUT /findings/{id}/label", s.handleSetLabel)
	s.mux.HandleFunc("GET /scans/{base}/diff/{head}", s.handleDiff)
}

// maxSARIFSize — ограничение размера загружаемого SARIF.
const maxSARIFSize = 64 << 20

// handleImportSARIF принимает SARIF любого анализатора:
// POST /sarif-imports?repo_url=...&commit_sha=...[&src_root=...], тело — SARIF 2.1.0.
func (s *Server) handleImportSARIF(w http.ResponseWriter, r *http.Request) {
	repoURL := r.URL.Query().Get("repo_url")
	if repoURL == "" {
		writeError(w, http.StatusBadRequest, "параметр repo_url обязателен")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSARIFSize))
	if err != nil {
		writeError(w, http.StatusBadRequest, "не удалось прочитать тело: "+err.Error())
		return
	}
	res, err := s.orch.ImportSARIF(r.Context(), repoURL, r.URL.Query().Get("commit_sha"), r.URL.Query().Get("src_root"), data)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, importSARIFResponse{ScanID: res.ScanID, Findings: res.Findings, Inherited: res.Inherited})
}

// handleSetLabel — разметка предупреждения экспертом (п. 5.5):
// PUT /findings/{id}/label {"label": "true_positive|false_positive|wont_fix|uncertain|"}.
func (s *Server) handleSetLabel(w http.ResponseWriter, r *http.Request) {
	var req setLabelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "некорректное тело запроса: "+err.Error())
		return
	}
	label := domain.Label(req.Label)
	if !label.Valid() {
		writeError(w, http.StatusBadRequest, "label: true_positive, false_positive, wont_fix, uncertain или пустая строка")
		return
	}
	err := s.repo.SetLabel(r.Context(), r.PathValue("id"), label, domain.LabelSourceManual, req.Comment)
	switch {
	case errors.Is(err, db.ErrNotFound):
		writeError(w, http.StatusNotFound, "предупреждение не найдено")
	case err != nil:
		log.Printf("handleSetLabel: %v", err)
		writeError(w, http.StatusInternalServerError, "не удалось сохранить разметку")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"id": r.PathValue("id"), "label": req.Label})
	}
}

// handleDiff — сравнение двух запусков по отпечаткам (п. 8.9):
// GET /scans/{base}/diff/{head}.
func (s *Server) handleDiff(w http.ResponseWriter, r *http.Request) {
	baseID, headID := r.PathValue("base"), r.PathValue("head")
	base, err := s.repo.ListFindings(r.Context(), baseID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ошибка получения находок")
		return
	}
	head, err := s.repo.ListFindings(r.Context(), headID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ошибка получения находок")
		return
	}
	d := compare.Diff(base, head)
	writeJSON(w, http.StatusOK, diffResponse{
		BaseScanID: baseID, HeadScanID: headID,
		NewCount: len(d.New), FixedCount: len(d.Fixed), UnchangedCount: len(d.Unchanged),
		HiddenFalsePositives: d.HiddenFalsePositives,
		New:                  toDTOs(d.New), Fixed: toDTOs(d.Fixed),
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if s.health != nil {
		s.health(w, r)
		return
	}
	if s.ml == nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "ml_service": "asynchronous"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	status := "ok"
	var mlStatus string
	if hc, err := s.ml.HealthCheck(ctx); err == nil && hc.Ok {
		mlStatus = hc.Status + " (модель " + hc.ModelVersion + ", набор " + hc.DatasetVersion + ")"
	} else if err == nil {
		mlStatus = hc.Status
		status = "degraded"
	} else {
		mlStatus = "недоступен: " + err.Error()
		status = "degraded"
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status":     status,
		"ml_service": mlStatus,
	})
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	var req createScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "некорректное тело запроса: "+err.Error())
		return
	}
	if req.RepoURL == "" {
		writeError(w, http.StatusBadRequest, "поле repo_url обязательно")
		return
	}

	scanID, err := s.orch.StartScan(r.Context(), req.RepoURL, req.CommitSHA)
	var invalid operations.InputError
	if errors.As(err, &invalid) {
		writeError(w, http.StatusBadRequest, invalid.Error())
		return
	}
	if err != nil {
		log.Printf("handleCreateScan: %v", err)
		writeError(w, http.StatusInternalServerError, "не удалось запустить сканирование")
		return
	}

	writeJSON(w, http.StatusAccepted, createScanResponse{ScanID: scanID, Status: string(domain.ScanStatusPending)})
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	scan, err := s.repo.GetScan(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ошибка получения скана")
		return
	}
	if scan == nil {
		writeError(w, http.StatusNotFound, "скан не найден")
		return
	}

	resp := scanStatusResponse{
		ScanID:    scan.ID,
		RepoURL:   scan.RepoURL,
		CommitSHA: scan.CommitSHA,
		Source:    scan.Source,
		Status:    string(scan.Status),
		Error:     scan.Error,
		StartedAt: scan.StartedAt.Format(time.RFC3339),
	}
	if scan.FinishedAt != nil {
		v := scan.FinishedAt.Format(time.RFC3339)
		resp.FinishedAt = &v
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleFindings — предупреждения запуска в порядке для эксперта (сначала
// неразмеченные с большей оценкой «истинное») и сводка.
func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	scan, err := s.repo.GetScan(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ошибка получения скана")
		return
	}
	if scan == nil {
		writeError(w, http.StatusNotFound, "скан не найден")
		return
	}
	sum, err := s.repo.Summary(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ошибка сводки")
		return
	}
	findings, err := s.repo.ListFindings(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ошибка получения предупреждений")
		return
	}
	writeJSON(w, http.StatusOK, findingsResponse{
		ScanID: id, Status: string(scan.Status),
		Summary: summaryDTO{Total: sum.Total, Labeled: sum.Labeled, Uncertain: sum.Uncertain, Scored: sum.Scored,
			SuggestedFalse: sum.SuggestedFalse, UnlabeledCritical: sum.UnlabeledCritical},
		Findings: toDTOs(findings),
	})
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("writeJSON: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
