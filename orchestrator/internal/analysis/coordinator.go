package analysis

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"codesec-monitor/internal/artifacts"
	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/durable"
	"codesec-monitor/internal/events"
	"codesec-monitor/internal/platform"
	"codesec-monitor/internal/scanners"
	"codesec-monitor/internal/source"
	"github.com/google/uuid"
)

const Schema = `
CREATE TABLE IF NOT EXISTS analysis_runs(id UUID PRIMARY KEY,request JSONB NOT NULL,state TEXT NOT NULL DEFAULT 'RUNNING',created_at TIMESTAMPTZ NOT NULL DEFAULT now(),finished_at TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS analysis_tasks(id UUID PRIMARY KEY,scan_id UUID NOT NULL REFERENCES analysis_runs(id),analyzer TEXT NOT NULL,result JSONB,UNIQUE(scan_id,analyzer));
ALTER TABLE analysis_tasks ADD COLUMN IF NOT EXISTS deadline_at TIMESTAMPTZ NOT NULL DEFAULT (now()+interval '45 minutes');
CREATE INDEX IF NOT EXISTS unfinished_analysis_tasks ON analysis_tasks(deadline_at) WHERE result IS NULL;
`

func Coordinator(r *platform.Runtime) func(context.Context, events.Event) error {
	return func(ctx context.Context, event events.Event) error {
		if err := event.Validate(); err != nil {
			return durable.Reject(err)
		}
		switch event.Type {
		case events.ScanRequested:
			var request events.ScanRequest
			if err := platform.Decode(event.Data, &request); err != nil {
				return durable.Reject(err)
			}
			if _, err := uuid.Parse(request.ScanID); err != nil {
				return durable.Reject(fmt.Errorf("scan id: %w", err))
			}
			if request.ScanID != event.CorrelationID {
				return durable.Reject(fmt.Errorf("scan/correlation mismatch"))
			}
			if request.RequestedAt.IsZero() {
				request.RequestedAt = event.OccurredAt
			}
			var exists bool
			if err := r.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM analysis_runs WHERE id=$1)`, request.ScanID).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return nil
			}
			if request.Import != nil {
				return importReport(ctx, r, request)
			}
			if request.CommitSHA == "" {
				sha, err := source.Resolve(ctx, request.RepoURL)
				if err != nil {
					return failedRequest(ctx, r, request, err)
				}
				request.CommitSHA = sha
			}
			if !source.ValidCommit(request.CommitSHA) {
				return failedRequest(ctx, r, request, fmt.Errorf("exact commit SHA is required"))
			}
			if len(request.Analyzers) == 0 {
				request.Analyzers = strings.Split(platform.Env("ANALYZERS", "clang,semgrep,gitleaks"), ",")
			}
			names := make([]string, 0, len(request.Analyzers))
			seen := map[string]bool{}
			for _, name := range request.Analyzers {
				name = strings.TrimSpace(name)
				if name != "clang" && name != "semgrep" && name != "gitleaks" {
					return failedRequest(ctx, r, request, fmt.Errorf("unknown analyzer %q", name))
				}
				if !seen[name] {
					names = append(names, name)
					seen[name] = true
				}
			}
			if len(names) == 0 {
				return failedRequest(ctx, r, request, fmt.Errorf("at least one analyzer is required"))
			}
			sort.Strings(names)
			request.Analyzers = names
			return durable.Transaction(ctx, r.DB, func(tx *sql.Tx) error {
				raw, err := json.Marshal(request)
				if err != nil {
					return err
				}
				inserted, err := tx.ExecContext(ctx, `INSERT INTO analysis_runs(id,request) VALUES($1,$2) ON CONFLICT DO NOTHING`, request.ScanID, string(raw))
				if err != nil {
					return err
				}
				n, err := inserted.RowsAffected()
				if err != nil {
					return err
				}
				if n == 0 {
					return nil
				}
				started, err := events.New(events.ScanStarted, r.Role, request.ScanID, "start", request)
				if err != nil {
					return err
				}
				if err = durable.Enqueue(ctx, tx, started); err != nil {
					return err
				}
				deadline := time.Now().UTC().Add(taskTimeout())
				for _, name := range names {
					id := uuid.NewSHA1(uuid.NameSpaceOID, []byte(request.ScanID+":"+name)).String()
					if _, err = tx.ExecContext(ctx, `INSERT INTO analysis_tasks(id,scan_id,analyzer,deadline_at) VALUES($1,$2,$3,$4)`, id, request.ScanID, name, deadline); err != nil {
						return err
					}
					job, err := events.New(events.AnalyzerRequested+"."+name, r.Role, request.ScanID, id, events.AnalyzerJob{Scan: request, TaskID: id, Analyzer: name})
					if err != nil {
						return err
					}
					if err = durable.Enqueue(ctx, tx, job); err != nil {
						return err
					}
				}
				return nil
			})
		case events.AnalyzerCompleted:
			var result events.AnalyzerResult
			if err := platform.Decode(event.Data, &result); err != nil {
				return durable.Reject(err)
			}
			if err := acceptResult(ctx, r, event, result); err != nil {
				return err
			}
			return finalize(ctx, r, result.Job.Scan.ScanID)
		default:
			return durable.Reject(fmt.Errorf("unexpected coordinator event %s", event.Type))
		}
	}
}

func taskTimeout() time.Duration {
	configured, err := time.ParseDuration(platform.Env("ANALYSIS_TASK_TIMEOUT", "45m"))
	if err != nil || configured <= 0 {
		return 45 * time.Minute
	}
	return configured
}

func acceptResult(ctx context.Context, r *platform.Runtime, event events.Event, result events.AnalyzerResult) error {
	if _, err := uuid.Parse(result.Job.TaskID); err != nil {
		return durable.Reject(fmt.Errorf("task id: %w", err))
	}
	if result.Job.Scan.ScanID != event.CorrelationID {
		return durable.Reject(fmt.Errorf("result correlation mismatch"))
	}
	// Establish ownership before classifying invalid business data as a failed task.
	// S3 is read outside the transaction so a slow object store does not hold SQL locks.
	var expectedScan, analyzer, state string
	var requestRaw, previous []byte
	err := r.DB.QueryRowContext(ctx, `SELECT t.scan_id,t.analyzer,r.request,r.state,t.result FROM analysis_tasks t JOIN analysis_runs r ON r.id=t.scan_id WHERE t.id=$1`, result.Job.TaskID).Scan(&expectedScan, &analyzer, &requestRaw, &state, &previous)
	if errors.Is(err, sql.ErrNoRows) {
		return durable.Reject(fmt.Errorf("unknown analyzer task %s", result.Job.TaskID))
	}
	if err != nil {
		return err
	}
	var request events.ScanRequest
	if err = json.Unmarshal(requestRaw, &request); err != nil {
		return err
	}
	if expectedScan != result.Job.Scan.ScanID || analyzer != result.Job.Analyzer || !strings.EqualFold(request.CommitSHA, result.Job.Scan.CommitSHA) || request.RepoURL != result.Job.Scan.RepoURL {
		return durable.Reject(fmt.Errorf("analyzer result does not match planned task"))
	}
	if state != "RUNNING" || len(previous) > 0 {
		return nil
	}
	invalid := validateResultShape(result)
	if invalid == nil && result.Findings.Key != "" {
		invalid = validateResultFindings(ctx, r, result)
		if invalid != nil {
			var permanent durable.Permanent
			if !errors.As(invalid, &permanent) {
				return invalid
			}
		}
	}
	if invalid != nil {
		result.Status = "FAILED"
		result.Error = "invalid analyzer result: " + invalid.Error()
		result.Findings = events.Artifact{}
		result.Coverage = events.Coverage{Known: false}
		if result.FinishedAt.IsZero() {
			result.FinishedAt = time.Now().UTC()
		}
	}
	result.Job.Scan = request
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	// First completed/recovered result wins, including a concurrent deadline recovery.
	_, err = r.DB.ExecContext(ctx, `UPDATE analysis_tasks t SET result=$2 FROM analysis_runs r WHERE t.id=$1 AND t.result IS NULL AND r.id=t.scan_id AND r.state='RUNNING'`, result.Job.TaskID, string(raw))
	return err
}

func validateResultShape(result events.AnalyzerResult) error {
	if result.Status != "COMPLETED" && result.Status != "PARTIAL" && result.Status != "FAILED" {
		return fmt.Errorf("invalid analyzer result status %q", result.Status)
	}
	if result.FinishedAt.IsZero() {
		return fmt.Errorf("finished_at is required")
	}
	if result.Status != "FAILED" && (result.Findings.Key == "" || len(result.Reports) == 0) {
		return fmt.Errorf("successful analyzer result requires report and findings artifacts")
	}
	c := result.Coverage
	if c.Known && (c.Eligible < 0 || c.Attempted < 0 || c.Succeeded < 0 || c.Failed < 0 || c.Attempted > c.Eligible || c.Succeeded+c.Failed != c.Attempted) {
		return fmt.Errorf("inconsistent coverage counters")
	}
	if c.Known && c.Failed > 0 && result.Status == "COMPLETED" {
		return fmt.Errorf("completed result contains failed analysis units")
	}
	return nil
}

func validateResultFindings(ctx context.Context, r *platform.Runtime, result events.AnalyzerResult) error {
	if result.Findings.Bucket != "analyzer-results" || result.Findings.Kind != "normalized-findings" {
		return durable.Reject(fmt.Errorf("expected normalized findings artifact"))
	}
	data, err := r.Objects.Get(ctx, result.Findings)
	if err != nil {
		var invalid artifacts.ValidationError
		if errors.As(err, &invalid) {
			return durable.Reject(err)
		}
		return err
	}
	var findings []domain.Finding
	if err = json.Unmarshal(data, &findings); err != nil {
		return durable.Reject(fmt.Errorf("invalid canonical findings: %w", err))
	}
	if findings == nil {
		return durable.Reject(fmt.Errorf("canonical findings must be a JSON array"))
	}
	seen := map[string]bool{}
	for _, finding := range findings {
		if finding.ScanID != result.Job.Scan.ScanID {
			return durable.Reject(fmt.Errorf("finding scan mismatch"))
		}
		if _, err = uuid.Parse(finding.ID); err != nil {
			return durable.Reject(fmt.Errorf("invalid finding id"))
		}
		if finding.Analyzer != result.Job.Analyzer {
			return durable.Reject(fmt.Errorf("finding analyzer mismatch"))
		}
		if seen[finding.ID] {
			return durable.Reject(fmt.Errorf("duplicate canonical finding id"))
		}
		seen[finding.ID] = true
	}
	return nil
}

func failedRequest(ctx context.Context, r *platform.Runtime, request events.ScanRequest, cause error) error {
	raw, err := json.Marshal([]domain.Finding{})
	if err != nil {
		return err
	}
	artifact, err := r.Objects.Put(ctx, "analyzer-results", request.ScanID+"/aggregate", "normalized-findings", "application/json", raw)
	if err != nil {
		return err
	}
	result := events.AnalysisResult{Scan: request, Status: "FAILED", Error: cause.Error(), Findings: artifact, FinishedAt: time.Now().UTC()}
	return durable.Transaction(ctx, r.DB, func(tx *sql.Tx) error {
		body, err := json.Marshal(request)
		if err != nil {
			return err
		}
		inserted, err := tx.ExecContext(ctx, `INSERT INTO analysis_runs(id,request,state,finished_at) VALUES($1,$2,'FAILED',now()) ON CONFLICT DO NOTHING`, request.ScanID, string(body))
		if err != nil {
			return err
		}
		n, err := inserted.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		out, err := events.New(events.AnalysisCompleted, r.Role, request.ScanID, "complete", result)
		if err != nil {
			return err
		}
		return durable.Enqueue(ctx, tx, out)
	})
}

func finalize(ctx context.Context, r *platform.Runtime, id string) error {
	var raw []byte
	var state string
	if err := r.DB.QueryRowContext(ctx, `SELECT request,state FROM analysis_runs WHERE id=$1`, id).Scan(&raw, &state); err != nil {
		return err
	}
	if state != "RUNNING" {
		return nil
	}
	var request events.ScanRequest
	if err := json.Unmarshal(raw, &request); err != nil {
		return err
	}
	rows, err := r.DB.QueryContext(ctx, `SELECT result FROM analysis_tasks WHERE scan_id=$1 ORDER BY analyzer`, id)
	if err != nil {
		return err
	}
	results := []events.AnalyzerResult{}
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			rows.Close()
			return err
		}
		if len(body) == 0 {
			rows.Close()
			return nil
		}
		var result events.AnalyzerResult
		if err := json.Unmarshal(body, &result); err != nil {
			rows.Close()
			return err
		}
		results = append(results, result)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(results) == 0 {
		return fmt.Errorf("running scan has no planned analysis tasks")
	}
	findings := []domain.Finding{}
	state = "COMPLETED"
	failed := 0
	messages := []string{}
	seen := map[string]bool{}
	for _, result := range results {
		if result.Status != "COMPLETED" {
			state = "PARTIAL"
		}
		if result.Status == "FAILED" {
			failed++
		}
		if result.Error != "" {
			messages = append(messages, result.Job.Analyzer+": "+result.Error)
		}
		if result.Findings.Key == "" {
			continue
		}
		data, err := r.Objects.Get(ctx, result.Findings)
		if err != nil {
			return err
		}
		var batch []domain.Finding
		if err = json.Unmarshal(data, &batch); err != nil {
			return durable.Reject(fmt.Errorf("invalid canonical findings: %w", err))
		}
		for _, finding := range batch {
			if finding.ScanID != id {
				return durable.Reject(fmt.Errorf("finding scan mismatch"))
			}
			if _, err := uuid.Parse(finding.ID); err != nil {
				return durable.Reject(fmt.Errorf("invalid finding id"))
			}
			if finding.Analyzer != result.Job.Analyzer {
				return durable.Reject(fmt.Errorf("finding analyzer mismatch"))
			}
			if seen[finding.ID] {
				return durable.Reject(fmt.Errorf("duplicate canonical finding id"))
			}
			seen[finding.ID] = true
			findings = append(findings, finding)
		}
	}
	if failed == len(results) {
		state = "FAILED"
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	data, err := json.Marshal(findings)
	if err != nil {
		return err
	}
	artifact, err := r.Objects.Put(ctx, "analyzer-results", id+"/aggregate", "normalized-findings", "application/json", data)
	if err != nil {
		return err
	}
	result := events.AnalysisResult{Scan: request, Status: state, Error: strings.Join(messages, "; "), Results: results, Findings: artifact, FinishedAt: time.Now().UTC()}
	return durable.Transaction(ctx, r.DB, func(tx *sql.Tx) error {
		updated, err := tx.ExecContext(ctx, `UPDATE analysis_runs SET state=$2,finished_at=now() WHERE id=$1 AND state='RUNNING'`, id, state)
		if err != nil {
			return err
		}
		n, err := updated.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		out, err := events.New(events.AnalysisCompleted, r.Role, id, "complete", result)
		if err != nil {
			return err
		}
		if err = durable.Enqueue(ctx, tx, out); err != nil {
			return err
		}
		if state != "FAILED" {
			out, err = events.New(events.ScoreRequested, r.Role, id, "score", events.ScoreRequest{Scan: request, Findings: artifact})
			if err != nil {
				return err
			}
			return durable.Enqueue(ctx, tx, out)
		}
		return nil
	})
}

func importReport(ctx context.Context, r *platform.Runtime, request events.ScanRequest) error {
	raw, err := r.Objects.Get(ctx, *request.Import)
	if err != nil {
		return err
	}
	var dir string
	if request.CommitSHA != "" {
		if !source.ValidCommit(request.CommitSHA) {
			return failedRequest(ctx, r, request, fmt.Errorf("exact commit SHA is required"))
		}
		path, cleanup, err := source.Checkout(ctx, request.RepoURL, request.CommitSHA, platform.Env("WORKSPACE_DIR", "/tmp/codesec-workspace"))
		if err != nil {
			return failedRequest(ctx, r, request, err)
		}
		defer cleanup()
		dir = path
	}
	findings, err := scanners.FromSARIF(raw, request.ScanID, request.SourceRoot, dir)
	if err != nil {
		return failedRequest(ctx, r, request, err)
	}
	for i := range findings {
		finding := &findings[i]
		finding.ID = uuid.NewSHA1(uuid.NameSpaceOID, []byte(request.ScanID+":"+finding.Fingerprint)).String()
		finding.CreatedAt = request.RequestedAt
	}
	if findings == nil {
		findings = []domain.Finding{}
	}
	data, err := json.Marshal(findings)
	if err != nil {
		return err
	}
	artifact, err := r.Objects.Put(ctx, "analyzer-results", request.ScanID+"/aggregate", "normalized-findings", "application/json", data)
	if err != nil {
		return err
	}
	result := events.AnalysisResult{Scan: request, Status: "COMPLETED", Results: []events.AnalyzerResult{{Job: events.AnalyzerJob{Scan: request, Analyzer: "sarif-import"}, Status: "COMPLETED", Reports: []events.Artifact{*request.Import}, Findings: artifact, Coverage: events.Coverage{Known: false}, FinishedAt: time.Now().UTC()}}, Findings: artifact, FinishedAt: time.Now().UTC()}
	return durable.Transaction(ctx, r.DB, func(tx *sql.Tx) error {
		body, err := json.Marshal(request)
		if err != nil {
			return err
		}
		inserted, err := tx.ExecContext(ctx, `INSERT INTO analysis_runs(id,request,state,finished_at) VALUES($1,$2,'COMPLETED',now()) ON CONFLICT DO NOTHING`, request.ScanID, string(body))
		if err != nil {
			return err
		}
		n, err := inserted.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		out, err := events.New(events.AnalysisCompleted, r.Role, request.ScanID, "complete", result)
		if err != nil {
			return err
		}
		if err = durable.Enqueue(ctx, tx, out); err != nil {
			return err
		}
		out, err = events.New(events.ScoreRequested, r.Role, request.ScanID, "score", events.ScoreRequest{Scan: request, Findings: artifact})
		if err != nil {
			return err
		}
		return durable.Enqueue(ctx, tx, out)
	})
}

// Recover reconciles expired tasks and retries finalization after infrastructure outages.
func Recover(ctx context.Context, r *platform.Runtime) {
	timer := time.NewTicker(5 * time.Second)
	defer timer.Stop()
	for {
		if err := RecoverOnce(ctx, r); err != nil && ctx.Err() == nil {
			log.Printf("coordinator recovery: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
func RecoverOnce(ctx context.Context, r *platform.Runtime) error {
	rows, err := r.DB.QueryContext(ctx, `SELECT t.id,t.scan_id,t.analyzer,r.request FROM analysis_tasks t JOIN analysis_runs r ON r.id=t.scan_id WHERE r.state='RUNNING' AND t.result IS NULL AND t.deadline_at<now() ORDER BY t.deadline_at LIMIT 100`)
	if err != nil {
		return err
	}
	type expiredTask struct {
		ID, ScanID, Analyzer string
		Request              events.ScanRequest
	}
	expired := []expiredTask{}
	for rows.Next() {
		var task expiredTask
		var raw []byte
		if err = rows.Scan(&task.ID, &task.ScanID, &task.Analyzer, &raw); err != nil {
			break
		}
		if err = json.Unmarshal(raw, &task.Request); err != nil {
			break
		}
		expired = append(expired, task)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	for _, task := range expired {
		result := events.AnalyzerResult{Job: events.AnalyzerJob{Scan: task.Request, TaskID: task.ID, Analyzer: task.Analyzer}, Status: "FAILED", Error: "analyzer result deadline exceeded", FinishedAt: time.Now().UTC()}
		raw, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if _, err = r.DB.ExecContext(ctx, `UPDATE analysis_tasks SET result=$2 WHERE id=$1 AND result IS NULL`, task.ID, string(raw)); err != nil {
			return err
		}
	}
	rows, err = r.DB.QueryContext(ctx, `SELECT r.id FROM analysis_runs r WHERE r.state='RUNNING' AND EXISTS(SELECT 1 FROM analysis_tasks t WHERE t.scan_id=r.id) AND NOT EXISTS(SELECT 1 FROM analysis_tasks t WHERE t.scan_id=r.id AND t.result IS NULL) ORDER BY r.created_at LIMIT 100`)
	if err != nil {
		return err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		ids = append(ids, id)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	var firstErr error
	for _, id := range ids {
		if err = finalize(ctx, r, id); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
