package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"strconv"
	"codesec-monitor/internal/durable"
	"codesec-monitor/internal/events"

	"codesec-monitor/internal/domain"
)

// Repository — все SQL-запросы модуля.
type Repository struct {
	conn *sql.DB
	emitFeedback bool
}

func NewRepository(conn *sql.DB) *Repository {
	return &Repository{conn: conn}
}

func NewExpertRepository(conn *sql.DB) *Repository { return &Repository{conn:conn, emitFeedback:true} }

// ErrNotFound — запись не найдена.
var ErrNotFound = errors.New("не найдено")

// CreateScan создаёт запись о запуске.
func (r *Repository) CreateScan(ctx context.Context, s domain.Scan) error {
	_, err := r.conn.ExecContext(ctx, `
		INSERT INTO scans (id, repo_url, commit_sha, status, started_at, source)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		s.ID, s.RepoURL, s.CommitSHA, s.Status, s.StartedAt, scanSource(s.Source),
	)
	if err != nil {
		return fmt.Errorf("insert scan: %w", err)
	}
	return nil
}

func scanSource(s string) string {
	if s == "" {
		return "scan"
	}
	return s
}

// SetScanCommit сохраняет фактический хеш коммита, на котором выполнен скан.
func (r *Repository) SetScanCommit(ctx context.Context, scanID, sha string) error {
	_, err := r.conn.ExecContext(ctx, `UPDATE scans SET commit_sha = $2 WHERE id = $1`, scanID, sha)
	return err
}

// UpdateScanStatus обновляет статус запуска; при завершении — время и ошибку.
func (r *Repository) UpdateScanStatus(ctx context.Context, scanID string, status domain.ScanStatus, errMsg string, finished bool) error {
	if finished {
		_, err := r.conn.ExecContext(ctx, `
			UPDATE scans SET status = $2, error = $3, finished_at = now()
			WHERE id = $1`, scanID, status, nullIfEmpty(errMsg))
		return err
	}
	_, err := r.conn.ExecContext(ctx, `UPDATE scans SET status = $2 WHERE id = $1`, scanID, status)
	return err
}

// GetScan возвращает запуск по ID (nil, если не найден).
func (r *Repository) GetScan(ctx context.Context, scanID string) (*domain.Scan, error) {
	row := r.conn.QueryRowContext(ctx, `
		SELECT id, repo_url, commit_sha, status, COALESCE(error, ''), started_at, finished_at, source
		FROM scans WHERE id = $1`, scanID)
	var s domain.Scan
	if err := row.Scan(&s.ID, &s.RepoURL, &s.CommitSHA, &s.Status, &s.Error, &s.StartedAt, &s.FinishedAt, &s.Source); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get scan: %w", err)
	}
	return &s, nil
}

// InsertFindings сохраняет предупреждения запуска в одной транзакции.
func (r *Repository) InsertFindings(ctx context.Context, findings []domain.Finding) error { return r.insertFindings(ctx,findings,false) }

func (r *Repository) InsertMissingFindings(ctx context.Context, findings []domain.Finding) error { return r.insertFindings(ctx,findings,true) }

func (r *Repository) insertFindings(ctx context.Context, findings []domain.Finding, ignoreConflicts bool) error {
	if len(findings) == 0 {
		return nil
	}
	tx, err := r.conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	insertSQL := `
		INSERT INTO findings (
			id, scan_id, type, rule_id, title, description, file_path, line,
			column_start, end_line, cwe, raw_severity,
			analyzer, analyzer_version, language, data_flow, flow_length,
			code_line, flow_code, flow_lines, fingerprint,
			label, label_source, labeled_at,
			ml_scored, ml_p_true, ml_suggestion, model_version, created_at, code_context, label_comment,
			llm_verdict, llm_confidence, llm_guard_line, llm_reasoning
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,
			$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,
			$32,$33,$34,$35
		)`
	if ignoreConflicts { insertSQL += " ON CONFLICT(id) DO NOTHING" }
	stmt,err := tx.PrepareContext(ctx,insertSQL)
	if err != nil {
		return fmt.Errorf("prepare insert findings: %w", err)
	}
	defer stmt.Close()

	for _, f := range findings {
		flow, err := json.Marshal(f.DataFlow)
		if err != nil {
			return fmt.Errorf("data_flow %s: %w", f.ID, err)
		}
		ctxLines, err := json.Marshal(f.CodeContext)
		if err != nil {
			return fmt.Errorf("code_context %s: %w", f.ID, err)
		}
		var labeledAt, pTrue, llmConfidence interface{}
		if f.Label != domain.LabelNone {
			labeledAt = f.CreatedAt
		}
		if f.MLScored {
			pTrue = f.MLPTrue
		}
		if f.LLMConfidence > 0 {
			llmConfidence = f.LLMConfidence
		}
		_, err = stmt.ExecContext(ctx,
			f.ID, f.ScanID, f.Type, f.RuleID, f.Title, f.Description, f.FilePath, f.Line,
			f.Column, f.EndLine, nullIfEmpty(f.CWE), f.RawSeverity,
			nullIfEmpty(f.Analyzer), nullIfEmpty(f.AnalyzerVersion), nullIfEmpty(f.Language), flow, len(f.DataFlow),
			nullIfEmpty(f.CodeLine), nullIfEmpty(f.FlowCode), f.FlowLines, nullIfEmpty(f.Fingerprint),
			nullIfEmpty(string(f.Label)), nullIfEmpty(string(f.LabelSource)), labeledAt,
			f.MLScored, pTrue, nullIfEmpty(string(f.MLSuggestion)), nullIfEmpty(f.ModelVersion), f.CreatedAt, ctxLines, nullIfEmpty(f.LabelComment),
			nullIfEmpty(f.LLMVerdict), llmConfidence, nullIfEmpty(f.LLMGuardLine), nullIfEmpty(f.LLMReasoning),
		)
		if err != nil {
			return fmt.Errorf("insert finding %s: %w", f.ID, err)
		}
	}
	return tx.Commit()
}

const findingColumns = `
	id, scan_id, type, COALESCE(rule_id, ''), COALESCE(title, ''), COALESCE(description, ''),
	COALESCE(file_path, ''), COALESCE(line, 0), COALESCE(column_start, 0), COALESCE(end_line, 0),
	COALESCE(cwe, ''), COALESCE(raw_severity, ''),
	COALESCE(analyzer, ''), COALESCE(analyzer_version, ''), COALESCE(language, ''),
	COALESCE(data_flow, 'null'::jsonb), COALESCE(code_line, ''), COALESCE(flow_code, ''), flow_lines,
	COALESCE(code_context, 'null'::jsonb),
	COALESCE(fingerprint, ''), COALESCE(label, ''), COALESCE(label_source, ''), COALESCE(label_comment, ''),
	ml_scored, COALESCE(ml_p_true, 0), COALESCE(ml_suggestion, ''), COALESCE(model_version, ''),
	created_at,
	COALESCE(llm_verdict, ''), COALESCE(llm_confidence, 0), COALESCE(llm_guard_line, ''), COALESCE(llm_reasoning, '')`

type rowScanner interface{ Scan(dest ...any) error }

func scanFinding(r rowScanner) (domain.Finding, error) {
	var f domain.Finding
	var flow, ctxLines []byte
	if err := r.Scan(
		&f.ID, &f.ScanID, &f.Type, &f.RuleID, &f.Title, &f.Description,
		&f.FilePath, &f.Line, &f.Column, &f.EndLine, &f.CWE, &f.RawSeverity,
		&f.Analyzer, &f.AnalyzerVersion, &f.Language,
		&flow, &f.CodeLine, &f.FlowCode, &f.FlowLines, &ctxLines,
		&f.Fingerprint, &f.Label, &f.LabelSource, &f.LabelComment,
		&f.MLScored, &f.MLPTrue, &f.MLSuggestion, &f.ModelVersion,
		&f.CreatedAt,
		&f.LLMVerdict, &f.LLMConfidence, &f.LLMGuardLine, &f.LLMReasoning,
	); err != nil {
		return f, err
	}
	if err := json.Unmarshal(flow, &f.DataFlow); err != nil {
		return f, fmt.Errorf("data_flow %s: %w", f.ID, err)
	}
	if err := json.Unmarshal(ctxLines, &f.CodeContext); err != nil {
		return f, fmt.Errorf("code_context %s: %w", f.ID, err)
	}
	return f, nil
}

// ListFindings возвращает предупреждения запуска. Порядок — для эксперта:
// сначала требующие решения (включая «недостаточно оснований»), по оценке «истинное»;
// предупреждения без оценки модели — после оценённых.
func (r *Repository) ListFindings(ctx context.Context, scanID string) ([]domain.Finding, error) {
	rows, err := r.conn.QueryContext(ctx, `SELECT `+findingColumns+`
		FROM findings WHERE scan_id = $1
		ORDER BY (label IN ('true_positive', 'false_positive', 'wont_fix')) IS TRUE, ml_p_true DESC NULLS LAST, file_path, line`, scanID)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()
	var out []domain.Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, fmt.Errorf("scan finding row: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// GetFinding возвращает предупреждение по ID или ошибку, включая ErrNotFound.
// При ошибке возвращается нулевое значение Finding; результат используется только при err == nil.
func (r *Repository) GetFinding(ctx context.Context, id string) (domain.Finding, error) {
	f, err := scanFinding(r.conn.QueryRowContext(ctx, `SELECT `+findingColumns+` FROM findings WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Finding{}, fmt.Errorf("get finding %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return domain.Finding{}, fmt.Errorf("get finding %s: %w", id, err)
	}
	return f, nil
}

// Summary — сводка по запуску.
func (r *Repository) Summary(ctx context.Context, scanID string) (domain.ScanSummary, error) {
	var s domain.ScanSummary
	err := r.conn.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COUNT(*) FILTER (WHERE label IN ('true_positive', 'false_positive', 'wont_fix')),
		       COUNT(*) FILTER (WHERE label = 'uncertain'),
		       COUNT(*) FILTER (WHERE ml_scored),
		       COUNT(*) FILTER (WHERE ml_suggestion = 'false_positive'),
		       COUNT(*) FILTER (WHERE (label IS NULL OR label = 'uncertain') AND raw_severity IN ('HIGH', 'CRITICAL'))
		FROM findings WHERE scan_id = $1`, scanID).
		Scan(&s.Total, &s.Labeled, &s.Uncertain, &s.Scored, &s.SuggestedFalse, &s.UnlabeledCritical)
	if err != nil {
		return s, fmt.Errorf("summary: %w", err)
	}
	return s, nil
}

// SetLabel сохраняет разметку предупреждения (п. 5.5 ГОСТ Р 71207-2024).
// Пустая разметка снимает её вместе с пояснением. labeled_at хранит время
// последнего решения, включая снятие метки, чтобы старое решение не
// восстановилось при переносе. comment == nil означает, что пояснение не
// передавалось (например, кнопка решения в строке таблицы), и сохранённое
// пояснение не меняется; пустая строка очищает его.
func (r *Repository) SetLabel(ctx context.Context, findingID string, label domain.Label, source domain.LabelSource, comment *string) error {
	if !label.Valid() { return fmt.Errorf("недопустимая разметка: %q",label) }
	setComment, text := comment != nil, ""
	if comment != nil { text = *comment }
	if label==domain.LabelNone { source=domain.LabelSourceNone; setComment, text = true, "" }
	var feedbackComment string
	return durable.Transaction(ctx,r.conn,func(tx *sql.Tx)error{
		var feedback events.Feedback
		err:=tx.QueryRowContext(ctx,`UPDATE findings SET label=NULLIF($2,''),label_source=NULLIF($3,''),
 label_comment=CASE WHEN $5 THEN NULLIF($4,'') ELSE label_comment END,
 labeled_at=now(),label_revision=label_revision+1 WHERE id=$1
 RETURNING id,scan_id,COALESCE(fingerprint,''),label_revision,COALESCE(label_comment,'')`,findingID,string(label),string(source),text,setComment).Scan(&feedback.FindingID,&feedback.ScanID,&feedback.Fingerprint,&feedback.Revision,&feedbackComment)
		if errors.Is(err,sql.ErrNoRows){return ErrNotFound};if err!=nil{return err}
		if !r.emitFeedback{return nil}
		if err=tx.QueryRowContext(ctx,`SELECT repo_url FROM scans WHERE id=$1`,feedback.ScanID).Scan(&feedback.RepoURL);err!=nil{return err}
		finding,err:=scanFinding(tx.QueryRowContext(ctx,`SELECT `+findingColumns+` FROM findings WHERE id=$1`,findingID));if err!=nil{return err}
		feedback.Finding=finding
		feedback.Label=label;feedback.Comment=feedbackComment;feedback.ChangedAt=time.Now().UTC()
		e,err:=events.New(events.LabelChanged,"expert",feedback.ScanID,feedback.FindingID+":"+strconv.FormatInt(feedback.Revision,10),feedback);if err!=nil{return err}
		return durable.Enqueue(ctx,tx,e)
	})
}

// InheritLabels переносит последнее решение по отпечатку только из более ранних
// запусков репозитория. Для одинакового started_at порядок задаёт UUID запуска.
// Перенесённая метка не считается новым решением эксперта. Снятие метки блокирует
// восстановление прежнего решения; собственные решения целевого запуска сохраняются.
func (r *Repository) InheritLabels(ctx context.Context, scanID string) (int, error) {
 res,err := r.conn.ExecContext(ctx, `
  UPDATE findings f
  SET label=prev.label,label_source='inherited',labeled_at=prev.labeled_at,label_comment=prev.label_comment
  FROM (
   SELECT DISTINCT ON(pf.fingerprint) pf.fingerprint,NULLIF(pf.label,'') AS label,pf.label_comment,pf.labeled_at
   FROM findings pf
   JOIN scans ps ON ps.id=pf.scan_id
   JOIN scans target ON target.id=$1
   WHERE ps.repo_url=target.repo_url
    AND (ps.started_at,ps.id)<(target.started_at,target.id)
    AND (NULLIF(pf.label,'') IS NOT NULL OR pf.label_revision>0)
    AND pf.label_source IS DISTINCT FROM 'inherited'
    AND pf.fingerprint IS NOT NULL
   ORDER BY pf.fingerprint,pf.labeled_at DESC NULLS LAST,pf.id DESC
  ) prev
  WHERE f.scan_id=$1 AND NULLIF(f.label,'') IS NULL AND f.label_revision=0
   AND f.fingerprint=prev.fingerprint AND prev.label IS NOT NULL`,scanID)
 if err!=nil{return 0,fmt.Errorf("inherit labels: %w",err)}
 n,err:=res.RowsAffected();if err!=nil{return 0,fmt.Errorf("inherit labels count: %w",err)}
 return int(n),nil
}

func nullIfEmpty(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// FinalDecisions — окончательные собственные решения эксперта по отпечаткам репозитория:
// последнее решение по отпечатку (снятое и «недостаточно оснований» исключают отпечаток), значение —
// анализатор и признак истинности («истинное» и «истинное, без исправления» — true,
// «ложное» — false). Унаследованные метки не учитываются: это не решения эксперта.
func (r *Repository) FinalDecisions(ctx context.Context, repoURL string) (map[string]Decision, error) {
	rows, err := r.conn.QueryContext(ctx, `
  SELECT fingerprint, analyzer, label FROM (
   SELECT DISTINCT ON (f.fingerprint) f.fingerprint, COALESCE(f.analyzer,'') AS analyzer, COALESCE(f.label,'') AS label
   FROM findings f JOIN scans s ON s.id=f.scan_id
   WHERE s.repo_url=$1 AND f.fingerprint IS NOT NULL AND f.label_source IS DISTINCT FROM 'inherited'
    AND (NULLIF(f.label,'') IS NOT NULL OR f.label_revision>0)
   ORDER BY f.fingerprint, f.labeled_at DESC NULLS LAST, f.id DESC
  ) last WHERE label IN ('true_positive','wont_fix','false_positive')`, repoURL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Decision{}
	for rows.Next() {
		var fp, analyzer, label string
		if err := rows.Scan(&fp, &analyzer, &label); err != nil {
			return nil, err
		}
		out[fp] = Decision{Analyzer: analyzer, True: label != "false_positive"}
	}
	return out, rows.Err()
}

// Decision — окончательное решение эксперта по отпечатку.
type Decision struct {
	Analyzer string
	True     bool
}

// ScanStats — показатели одного запуска для страницы аналитики.
type ScanStats struct {
	ScanID    string
	StartedAt time.Time
	Status    domain.ScanStatus
	Total     int
	True      int
	False     int
	WontFix   int
	Uncertain int
	Unlabeled int
	Inherited int // решения, перенесённые по отпечатку
	SuggestFP int // подсказка модели «вероятно ложное»
	Scored    int
}

// CountRow — пара «имя — число» (анализатор, правило).
type CountRow struct {
	Name  string
	Count int
	Mode  string // режим разметки для анализатора (по версии модели), если есть
}

// RepoAnalytics — динамика запусков репозитория (последние limit) и состав последнего запуска.
func (r *Repository) RepoAnalytics(ctx context.Context, repoURL string, limit int) ([]ScanStats, []CountRow, []CountRow, error) {
	rows, err := r.conn.QueryContext(ctx, `
  SELECT s.id, s.started_at, s.status,
   count(f.id),
   count(f.id) FILTER (WHERE f.label='true_positive'),
   count(f.id) FILTER (WHERE f.label='false_positive'),
   count(f.id) FILTER (WHERE f.label='wont_fix'),
   count(f.id) FILTER (WHERE f.label='uncertain'),
   count(f.id) FILTER (WHERE NULLIF(f.label,'') IS NULL),
   count(f.id) FILTER (WHERE f.label_source='inherited'),
   count(f.id) FILTER (WHERE f.ml_suggestion='false_positive'),
   count(f.id) FILTER (WHERE f.ml_scored)
  FROM (SELECT * FROM scans WHERE repo_url=$1 ORDER BY started_at DESC, id DESC LIMIT $2) s
  LEFT JOIN findings f ON f.scan_id=s.id
  GROUP BY s.id, s.started_at, s.status
  ORDER BY s.started_at, s.id`, repoURL, limit)
	if err != nil {
		return nil, nil, nil, err
	}
	var stats []ScanStats
	for rows.Next() {
		var x ScanStats
		if err := rows.Scan(&x.ScanID, &x.StartedAt, &x.Status, &x.Total, &x.True, &x.False, &x.WontFix, &x.Uncertain,
			&x.Unlabeled, &x.Inherited, &x.SuggestFP, &x.Scored); err != nil {
			rows.Close()
			return nil, nil, nil, err
		}
		stats = append(stats, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(stats) == 0 {
		return stats, nil, nil, err
	}
	last := stats[len(stats)-1].ScanID
	group := func(q string) ([]CountRow, error) {
		rs, err := r.conn.QueryContext(ctx, q, last)
		if err != nil {
			return nil, err
		}
		defer rs.Close()
		var out []CountRow
		for rs.Next() {
			var c CountRow
			if err := rs.Scan(&c.Name, &c.Count, &c.Mode); err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		return out, rs.Err()
	}
	analyzers, err := group(`SELECT COALESCE(analyzer,''), count(*), COALESCE(max(model_version) FILTER (WHERE ml_scored),'')
  FROM findings WHERE scan_id=$1 GROUP BY 1 ORDER BY 2 DESC, 1`)
	if err != nil {
		return nil, nil, nil, err
	}
	rules, err := group(`SELECT COALESCE(analyzer,'')||' · '||COALESCE(rule_id,''), count(*), ''
  FROM findings WHERE scan_id=$1 GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10`)
	return stats, analyzers, rules, err
}
