package expert

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"codesec-monitor/internal/durable"
	"codesec-monitor/internal/events"
	"codesec-monitor/internal/platform"
	"github.com/google/uuid"
)

type ReportSnapshot struct {
	ID               string        `json:"id"`
	RepoURL          string        `json:"repo_url"`
	From             *time.Time    `json:"from,omitempty"`
	To               *time.Time    `json:"to,omitempty"`
	CreatedAt        time.Time     `json:"created_at"`
	Checks           int           `json:"checks"`
	Completed        int           `json:"completed"`
	Partial          int           `json:"partial"`
	Failed           int           `json:"failed"`
	Findings         int           `json:"findings"`
	True             int           `json:"true"`
	False            int           `json:"false"`
	WontFix          int           `json:"wont_fix"`
	Uncertain        int           `json:"uncertain"`
	Unlabeled        int           `json:"unlabeled"`
	MLScored         int           `json:"ml_scored"`
	MLSuggestedFalse int           `json:"ml_suggested_false"`
	MLCompared       int           `json:"ml_compared"`
	MLAgreed         int           `json:"ml_agreed"`
	Coverage         []CoverageRow `json:"coverage"`
	Models           []string      `json:"models"`
}
type CoverageRow struct {
	ScanID   string          `json:"scan_id"`
	Analyzer string          `json:"analyzer"`
	Status   string          `json:"status"`
	Coverage events.Coverage `json:"coverage"`
}

func (s *Service) Reports(mux *http.ServeMux) {
	mux.HandleFunc("POST /reports", s.createReport)
	mux.HandleFunc("POST /ui/reports", s.createReport)
	mux.HandleFunc("GET /ui/reports", s.listReports)
	mux.HandleFunc("GET /reports", s.listReports)
	mux.HandleFunc("GET /reports/{id}", s.downloadReport)
	mux.HandleFunc("GET /reports/{id}/data", s.reportData)
	mux.HandleFunc("GET /scans/{id}/artifacts", s.artifacts)
	mux.HandleFunc("GET /ui/scans/{id}/artifacts", s.artifacts)
	mux.HandleFunc("GET /artifacts/analyzer-results/{scan}/{analyzer}", s.downloadAnalyzer)
}
func (s *Service) createReport(w http.ResponseWriter, r *http.Request) {
	var q struct {
		RepoURL string     `json:"repo_url"`
		From    *time.Time `json:"from"`
		To      *time.Time `json:"to"`
	}
	form := strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")
	if form {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			platform.JSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		q.RepoURL = r.FormValue("repo_url")
		for name, dst := range map[string]**time.Time{"from": &q.From, "to": &q.To} {
			if v := strings.TrimSpace(r.FormValue(name)); v != "" {
				t, err := time.ParseInLocation("2006-01-02", v, msk())
				if err != nil {
					platform.JSON(w, 400, map[string]string{"error": name + ": expected YYYY-MM-DD"})
					return
				}
				*dst = &t
			}
		}
	} else if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q); err != nil {
		platform.JSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if q.From != nil && q.To != nil && !q.From.Before(*q.To) {
		platform.JSON(w, 400, map[string]string{"error": "from must precede to"})
		return
	}
	ctx := r.Context()
	snapshot := ReportSnapshot{ID: uuid.NewString(), RepoURL: q.RepoURL, From: q.From, To: q.To, CreatedAt: time.Now().UTC(), Coverage: []CoverageRow{}, Models: []string{}}
	readTx, err := s.R.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		s.reportError(w, err)
		return
	}
	defer readTx.Rollback()
	filter := ` ($1='' OR s.repo_url=$1) AND ($2::timestamptz IS NULL OR s.started_at >= $2) AND ($3::timestamptz IS NULL OR s.started_at < $3)`
	err = readTx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE s.status='COMPLETED'),count(*) FILTER(WHERE s.status='PARTIAL'),count(*) FILTER(WHERE s.status='FAILED') FROM scans s WHERE`+filter, q.RepoURL, q.From, q.To).Scan(&snapshot.Checks, &snapshot.Completed, &snapshot.Partial, &snapshot.Failed)
	if err != nil {
		s.reportError(w, err)
		return
	}
	err = readTx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE f.label='true_positive'),count(*) FILTER(WHERE f.label='false_positive'),count(*) FILTER(WHERE f.label='wont_fix'),count(*) FILTER(WHERE f.label='uncertain'),count(*) FILTER(WHERE f.label IS NULL),
 count(*) FILTER(WHERE f.ml_scored),count(*) FILTER(WHERE f.ml_scored AND f.ml_suggestion='false_positive'),
 count(*) FILTER(WHERE f.ml_scored AND f.label IN ('true_positive','false_positive') AND f.label_source='manual'),
 count(*) FILTER(WHERE f.ml_scored AND f.label IN ('true_positive','false_positive') AND f.label_source='manual' AND f.label=f.ml_suggestion)
 FROM findings f JOIN scans s ON s.id=f.scan_id WHERE`+filter, q.RepoURL, q.From, q.To).Scan(&snapshot.Findings, &snapshot.True, &snapshot.False, &snapshot.WontFix, &snapshot.Uncertain, &snapshot.Unlabeled, &snapshot.MLScored, &snapshot.MLSuggestedFalse, &snapshot.MLCompared, &snapshot.MLAgreed)
	if err != nil {
		s.reportError(w, err)
		return
	}
	rows, err := readTx.QueryContext(ctx, `SELECT a.scan_id,a.result FROM expert_analyses a JOIN scans s ON s.id=a.scan_id WHERE`+filter+` ORDER BY s.started_at`, q.RepoURL, q.From, q.To)
	if err != nil {
		s.reportError(w, err)
		return
	}
	for rows.Next() {
		var id string
		var raw []byte
		if err = rows.Scan(&id, &raw); err != nil {
			break
		}
		var res events.AnalysisResult
		if err = json.Unmarshal(raw, &res); err != nil {
			break
		}
		for _, a := range res.Results {
			snapshot.Coverage = append(snapshot.Coverage, CoverageRow{ScanID: id, Analyzer: a.Job.Analyzer, Status: a.Status, Coverage: a.Coverage})
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		s.reportError(w, err)
		return
	}
	rows, err = readTx.QueryContext(ctx, `SELECT DISTINCT f.model_version FROM findings f JOIN scans s ON s.id=f.scan_id WHERE f.ml_scored AND`+filter+` ORDER BY f.model_version`, q.RepoURL, q.From, q.To)
	if err != nil {
		s.reportError(w, err)
		return
	}
	for rows.Next() {
		var model string
		if err = rows.Scan(&model); err != nil {
			break
		}
		snapshot.Models = append(snapshot.Models, model)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		s.reportError(w, err)
		return
	}
	if err = readTx.Commit(); err != nil {
		s.reportError(w, err)
		return
	}
	var html bytes.Buffer
	if err = businessTemplate.Execute(&html, snapshot); err != nil {
		s.reportError(w, err)
		return
	}
	ref, err := s.R.Objects.Put(ctx, "business-reports", snapshot.ID+"/document", "business-report", "text/html; charset=utf-8", html.Bytes())
	if err != nil {
		s.reportError(w, err)
		return
	}
	data, _ := json.Marshal(snapshot)
	jsonRef, err := s.R.Objects.Put(ctx, "business-reports", snapshot.ID+"/data", "business-report-data", "application/json", data)
	if err != nil {
		s.reportError(w, err)
		return
	}
	refs := map[string]events.Artifact{"document": ref, "data": jsonRef}
	raw, _ := json.Marshal(refs)
	// The document and its publication event are recorded together.
	out, err := events.New(events.BusinessReportReady, "expert", snapshot.ID, "ready", map[string]any{"report_id": snapshot.ID, "artifacts": refs})
	if err != nil {
		s.reportError(w, err)
		return
	}
	err = durable.Transaction(ctx, s.R.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO business_reports(id,repo_url,period_from,period_to,artifact,snapshot) VALUES($1,$2,$3,$4,$5,$6)`, snapshot.ID, q.RepoURL, q.From, q.To, string(raw), string(data)); err != nil {
			return err
		}
		return durable.Enqueue(ctx, tx, out)
	})
	if err != nil {
		s.reportError(w, err)
		return
	}
	if form {
		http.Redirect(w, r, "/reports/"+snapshot.ID, http.StatusSeeOther)
		return
	}
	platform.JSON(w, 201, map[string]any{"id": snapshot.ID, "url": "/reports/" + snapshot.ID, "artifacts": refs, "snapshot": snapshot})
}

func (s *Service) listReports(w http.ResponseWriter, r *http.Request) {
	rows, err := s.R.DB.QueryContext(r.Context(), `SELECT id,repo_url,created_at,artifact,period_from,period_to FROM business_reports ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		s.reportError(w, err)
		return
	}
	defer rows.Close()
	list := []any{}
	for rows.Next() {
		var id, repo string
		var at time.Time
		var a json.RawMessage
		var from, to *time.Time
		if err = rows.Scan(&id, &repo, &at, &a, &from, &to); err != nil {
			s.reportError(w, err)
			return
		}
		list = append(list, map[string]any{"id": id, "repo_url": repo, "created_at": at, "url": "/reports/" + id,
			"data_url": "/reports/" + id + "/data", "artifacts": a, "from": from, "to": to})
	}
	if err = rows.Err(); err != nil {
		s.reportError(w, err)
		return
	}
	if r.URL.Path == "/ui/reports" {
		repos := []string{}
		if rr, err := s.R.DB.QueryContext(r.Context(), `SELECT DISTINCT repo_url FROM scans ORDER BY 1`); err == nil {
			for rr.Next() {
				var repo string
				if rr.Scan(&repo) == nil && repo != "" {
					repos = append(repos, repo)
				}
			}
			rr.Close()
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = reportListTemplate.Execute(w, map[string]any{"Reports": list, "Repos": repos})
		return
	}
	platform.JSON(w, 200, list)
}
func (s *Service) downloadReport(w http.ResponseWriter, r *http.Request) {
	s.readReport(w, r, "document")
}
func (s *Service) reportData(w http.ResponseWriter, r *http.Request) { s.readReport(w, r, "data") }
func (s *Service) readReport(w http.ResponseWriter, r *http.Request, part string) {
	var raw []byte
	if err := s.R.DB.QueryRowContext(r.Context(), `SELECT artifact FROM business_reports WHERE id=$1`, r.PathValue("id")).Scan(&raw); err != nil {
		s.lookupError(w, err, "report not found")
		return
	}
	var refs map[string]events.Artifact
	if err := json.Unmarshal(raw, &refs); err != nil {
		s.reportError(w, err)
		return
	}
	ref, ok := refs[part]
	if !ok {
		s.reportError(w, fmt.Errorf("missing report artifact"))
		return
	}
	data, err := s.R.Objects.Get(r.Context(), ref)
	if err != nil {
		s.reportError(w, err)
		return
	}
	w.Header().Set("Content-Type", ref.ContentType)
	w.Write(data)
}
func (s *Service) artifacts(w http.ResponseWriter, r *http.Request) {
	var raw []byte
	if err := s.R.DB.QueryRowContext(r.Context(), `SELECT result FROM expert_analyses WHERE scan_id=$1`, r.PathValue("id")).Scan(&raw); err != nil {
		s.lookupError(w, err, "analysis not found")
		return
	}
	var result events.AnalysisResult
	if err := json.Unmarshal(raw, &result); err != nil {
		s.reportError(w, err)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/ui/") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = analyzerListTemplate.Execute(w, result)
		return
	}
	platform.JSON(w, 200, result)
}
func (s *Service) downloadAnalyzer(w http.ResponseWriter, r *http.Request) {
	var raw []byte
	if err := s.R.DB.QueryRowContext(r.Context(), `SELECT result FROM expert_analyses WHERE scan_id=$1`, r.PathValue("scan")).Scan(&raw); err != nil {
		s.lookupError(w, err, "analysis not found")
		return
	}
	var result events.AnalysisResult
	if err := json.Unmarshal(raw, &result); err != nil {
		s.reportError(w, err)
		return
	}
	for _, a := range result.Results {
		if a.Job.Analyzer == r.PathValue("analyzer") && len(a.Reports) > 0 {
			data, err := s.R.Objects.Get(r.Context(), a.Reports[0])
			if err != nil {
				s.reportError(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/sarif+json")
			w.Write(data)
			return
		}
	}
	platform.JSON(w, 404, map[string]string{"error": "analyzer artifact not found"})
}
func (s *Service) lookupError(w http.ResponseWriter, err error, message string) {
	if errors.Is(err, sql.ErrNoRows) {
		platform.JSON(w, 404, map[string]string{"error": message})
		return
	}
	s.reportError(w, err)
}
func (s *Service) reportError(w http.ResponseWriter, err error) {
	platform.JSON(w, 500, map[string]string{"error": err.Error()})
}
