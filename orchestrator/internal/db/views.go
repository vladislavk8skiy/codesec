package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"codesec-monitor/internal/domain"
)

// Запросы для интерфейса эксперта.

// ProjectSummary — репозиторий и его последний запуск.
type ProjectSummary struct {
	RepoURL       string
	Scans         int
	LastScan      domain.Scan
	LastTotal     int
	LastUnlabeled int // включая uncertain
	LastUncertain int
	// Истинные (true_positive) в последнем запуске: дефекты, которые
	// ещё не исправлены (п. 5.9).
	LastTrueOpen int
}

// ListProjects — репозитории по времени последнего запуска (новые сверху).
func (r *Repository) ListProjects(ctx context.Context) ([]ProjectSummary, error) {
	rows, err := r.conn.QueryContext(ctx, `
		WITH last AS (
			SELECT DISTINCT ON (repo_url) *
			FROM scans ORDER BY repo_url, started_at DESC
		), cnt AS (
			SELECT repo_url, COUNT(*) AS scans FROM scans GROUP BY repo_url
		)
		SELECT l.repo_url, c.scans, l.id, l.commit_sha, l.status, COALESCE(l.error, ''),
		       l.started_at, l.finished_at, l.source,
		       COUNT(f.id),
		       COUNT(f.id) FILTER (WHERE f.label IS NULL OR f.label = 'uncertain'),
		       COUNT(f.id) FILTER (WHERE f.label = 'uncertain'),
		       COUNT(f.id) FILTER (WHERE f.label = 'true_positive')
		FROM last l
		JOIN cnt c USING (repo_url)
		LEFT JOIN findings f ON f.scan_id = l.id
		GROUP BY l.repo_url, c.scans, l.id, l.commit_sha, l.status, l.error, l.started_at, l.finished_at, l.source
		ORDER BY l.started_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()
	var out []ProjectSummary
	for rows.Next() {
		var p ProjectSummary
		s := &p.LastScan
		if err := rows.Scan(&p.RepoURL, &p.Scans, &s.ID, &s.CommitSHA, &s.Status, &s.Error,
			&s.StartedAt, &s.FinishedAt, &s.Source, &p.LastTotal, &p.LastUnlabeled, &p.LastUncertain, &p.LastTrueOpen); err != nil {
			return nil, err
		}
		s.RepoURL = p.RepoURL
		out = append(out, p)
	}
	return out, rows.Err()
}

// ScanRow — запуск со сводкой.
type ScanRow struct {
	domain.Scan
	Total, Labeled, Uncertain, Scored, SuggestedFalse int
}

// ListScans — запуски репозитория, новые сверху.
func (r *Repository) ListScans(ctx context.Context, repoURL string) ([]ScanRow, error) {
	rows, err := r.conn.QueryContext(ctx, `
		SELECT s.id, s.repo_url, s.commit_sha, s.status, COALESCE(s.error, ''), s.started_at, s.finished_at, s.source,
		       COUNT(f.id),
		       COUNT(f.id) FILTER (WHERE f.label IN ('true_positive', 'false_positive', 'wont_fix')),
		       COUNT(f.id) FILTER (WHERE f.label = 'uncertain'),
		       COUNT(f.id) FILTER (WHERE f.ml_scored),
		       COUNT(f.id) FILTER (WHERE f.ml_suggestion = 'false_positive')
		FROM scans s LEFT JOIN findings f ON f.scan_id = s.id
		WHERE s.repo_url = $1
		GROUP BY s.id
		ORDER BY s.started_at DESC`, repoURL)
	if err != nil {
		return nil, fmt.Errorf("list scans: %w", err)
	}
	defer rows.Close()
	var out []ScanRow
	for rows.Next() {
		var s ScanRow
		if err := rows.Scan(&s.ID, &s.RepoURL, &s.CommitSHA, &s.Status, &s.Error, &s.StartedAt, &s.FinishedAt, &s.Source,
			&s.Total, &s.Labeled, &s.Uncertain, &s.Scored, &s.SuggestedFalse); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// PreviousScan — предыдущий завершённый запуск того же репозитория (nil, если нет).
func (r *Repository) PreviousScan(ctx context.Context, scan domain.Scan) (*domain.Scan, error) {
	var p domain.Scan
	err := r.conn.QueryRowContext(ctx, `
		SELECT id, repo_url, commit_sha, status, COALESCE(error, ''), started_at, finished_at, source
		FROM scans
		WHERE repo_url = $1 AND started_at < $2 AND status = 'COMPLETED'
		ORDER BY started_at DESC LIMIT 1`, scan.RepoURL, scan.StartedAt).
		Scan(&p.ID, &p.RepoURL, &p.CommitSHA, &p.Status, &p.Error, &p.StartedAt, &p.FinishedAt, &p.Source)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("previous scan: %w", err)
	}
	return &p, nil
}

// HistoryEntry — то же предупреждение (по отпечатку) в одном из запусков.
type HistoryEntry struct {
	ScanID       string
	FindingID    string
	CommitSHA    string
	StartedAt    time.Time
	Line         int
	Label        domain.Label
	LabelSource  domain.LabelSource
	LabelComment string
}

// FingerprintHistory — все появления предупреждения с этим отпечатком в
// запусках репозитория, новые сверху.
func (r *Repository) FingerprintHistory(ctx context.Context, repoURL, fingerprint string) ([]HistoryEntry, error) {
	rows, err := r.conn.QueryContext(ctx, `
		SELECT s.id, f.id, s.commit_sha, s.started_at, COALESCE(f.line, 0),
		       COALESCE(f.label, ''), COALESCE(f.label_source, ''), COALESCE(f.label_comment, '')
		FROM findings f JOIN scans s ON s.id = f.scan_id
		WHERE s.repo_url = $1 AND f.fingerprint = $2
		ORDER BY s.started_at DESC`, repoURL, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("fingerprint history: %w", err)
	}
	defer rows.Close()
	var out []HistoryEntry
	for rows.Next() {
		var h HistoryEntry
		if err := rows.Scan(&h.ScanID, &h.FindingID, &h.CommitSHA, &h.StartedAt, &h.Line, &h.Label, &h.LabelSource, &h.LabelComment); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
