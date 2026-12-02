package expert

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	"codesec-monitor/internal/db"
	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/durable"
	"codesec-monitor/internal/events"
	"codesec-monitor/internal/operations"
	"codesec-monitor/internal/platform"
	"codesec-monitor/internal/sarif"
	"codesec-monitor/internal/source"
	"github.com/google/uuid"
)

const Schema = `CREATE TABLE IF NOT EXISTS expert_analyses(scan_id UUID PRIMARY KEY REFERENCES scans(id),result JSONB NOT NULL,received_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS expert_ml_results(scan_id UUID PRIMARY KEY REFERENCES scans(id),result JSONB NOT NULL,received_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS business_reports(id UUID PRIMARY KEY,repo_url TEXT NOT NULL,period_from TIMESTAMPTZ,period_to TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT now(),artifact JSONB NOT NULL,snapshot JSONB NOT NULL);`

type Service struct {
	R    *platform.Runtime
	Repo *db.Repository
}

func (s *Service) StartScan(ctx context.Context, repo, commit string) (string, error) {
	req, err := s.request(repo, commit)
	if err != nil {
		return "", err
	}
	if err = s.submit(ctx, req); err != nil {
		return "", err
	}
	return req.ScanID, nil
}
func (s *Service) request(repo, commit string) (events.ScanRequest, error) {
	u, err := url.Parse(repo)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return events.ScanRequest{}, operations.InputError{Msg: "укажите HTTP(S)-адрес репозитория без учётных данных"}
	}
	if commit != "" && !source.ValidCommit(commit) {
		return events.ScanRequest{}, operations.InputError{Msg: "требуется полный SHA коммита (40 или 64 шестнадцатеричных символа) или пустое поле"}
	}
	return events.ScanRequest{ScanID: uuid.NewString(), RepoURL: repo, CommitSHA: commit, RequestedAt: time.Now().UTC()}, nil
}
func (s *Service) ImportSARIF(ctx context.Context, repo, commit, root string, data []byte) (domain.ImportResult, error) {
	if _, err := sarif.Parse(data); err != nil {
		return domain.ImportResult{}, err
	}
	// Imports without a repository checkout remain supported for external reports.
	req := events.ScanRequest{ScanID: uuid.NewString(), RepoURL: repo, CommitSHA: commit, RequestedAt: time.Now().UTC(), SourceRoot: root}
	if repo == "" {
		return domain.ImportResult{}, operations.InputError{Msg: "repo_url обязателен"}
	}
	if commit != "" {
		if _, err := s.request(repo, commit); err != nil {
			return domain.ImportResult{}, err
		}
	}
	ref, err := s.R.Objects.Put(ctx, "analyzer-results", req.ScanID+"/import", "analyzer-sarif", "application/sarif+json", data)
	if err != nil {
		return domain.ImportResult{}, err
	}
	req.Import = &ref
	if err = s.submit(ctx, req); err != nil {
		return domain.ImportResult{}, err
	}
	return domain.ImportResult{ScanID: req.ScanID}, nil
}
func (s *Service) submit(ctx context.Context, req events.ScanRequest) error {
	return durable.Transaction(ctx, s.R.DB, func(tx *sql.Tx) error {
		source := "scan"
		if req.Import != nil {
			source = "sarif-import"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO scans(id,repo_url,commit_sha,status,started_at,source) VALUES($1,$2,$3,'PENDING',$4,$5)`, req.ScanID, req.RepoURL, req.CommitSHA, req.RequestedAt, source); err != nil {
			return err
		}
		e, err := events.New(events.ScanRequested, "expert", req.ScanID, "request", req)
		if err != nil {
			return err
		}
		return durable.Enqueue(ctx, tx, e)
	})
}

func (s *Service) Handle(ctx context.Context, e events.Event) error {
	switch e.Type {
	case events.ScanStarted:
		var req events.ScanRequest
		if err := platform.Decode(e.Data, &req); err != nil {
			return err
		}
		return s.ensureScan(ctx, req, "RUNNING", "")
	case events.AnalysisCompleted:
		var result events.AnalysisResult
		if err := platform.Decode(e.Data, &result); err != nil {
			return err
		}
		var done bool
		if err := s.R.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM expert_analyses WHERE scan_id=$1)`, result.Scan.ScanID).Scan(&done); err != nil {
			return err
		}
		if done {
			return nil
		}
		raw, err := s.R.Objects.Get(ctx, result.Findings)
		if err != nil {
			return err
		}
		var fs []domain.Finding
		if err := json.Unmarshal(raw, &fs); err != nil {
			return err
		}
		if err = s.ensureScan(ctx, result.Scan, "RUNNING", ""); err != nil {
			return err
		}
		for i := range fs {
			if fs[i].ScanID != result.Scan.ScanID {
				return fmt.Errorf("finding scan mismatch")
			}
			fs[i].Label = domain.LabelNone
			fs[i].LabelSource = domain.LabelSourceNone
			fs[i].LabelComment = ""
		}
		if err = s.Repo.InsertMissingFindings(ctx, fs); err != nil {
			return err
		}
		if _, err = s.Repo.InheritLabels(ctx, result.Scan.ScanID); err != nil {
			return err
		}
		data, _ := json.Marshal(result)
		return durable.Transaction(ctx, s.R.DB, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE scans SET status=$2,error=NULLIF($3,''),finished_at=$4 WHERE id=$1`, result.Scan.ScanID, result.Status, result.Error, result.FinishedAt); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO expert_analyses(scan_id,result) VALUES($1,$2) ON CONFLICT DO NOTHING`, result.Scan.ScanID, string(data))
			return err
		})
	case events.ScoreCompleted:
		var result events.ScoreResult
		if err := platform.Decode(e.Data, &result); err != nil {
			return err
		}
		var exists bool
		if err := s.R.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM expert_analyses WHERE scan_id=$1)`, result.Scan.ScanID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return durable.Wait(fmt.Errorf("analysis projection is not ready"))
		}
		var scores []events.Score
		if result.Status == "COMPLETED" {
			raw, err := s.R.Objects.Get(ctx, result.Scores)
			if err != nil {
				return err
			}
			if err = json.Unmarshal(raw, &scores); err != nil {
				return err
			}
		}
		return durable.Transaction(ctx, s.R.DB, func(tx *sql.Tx) error {
			if result.Status == "COMPLETED" {
				var expected int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE scan_id=$1`, result.Scan.ScanID).Scan(&expected); err != nil {
					return err
				}
				if len(scores) != expected {
					return fmt.Errorf("incomplete model score vector")
				}
			}
			seen := map[string]bool{}
			for _, score := range scores {
				if seen[score.FindingID] {
					return fmt.Errorf("duplicate model score")
				}
				seen[score.FindingID] = true
				if score.PTrue < 0 || score.PTrue > 1 {
					return fmt.Errorf("invalid model score")
				}
				// пустая подсказка допустима: в холодном режиме без языковой модели оценка
				// служит только для упорядочения (глава 2, подраздел 2.5)
				if score.Scored && score.Suggestion != "true_positive" && score.Suggestion != "false_positive" && score.Suggestion != "" {
					return fmt.Errorf("invalid model suggestion")
				}
				version := result.ModelVersion
				if score.ModelVersion != "" { // режим по паре «проект — анализатор»
					version = score.ModelVersion
				}
				if err := applyScore(ctx, tx, result.Scan.ScanID, version, score); err != nil {
					return err
				}
			}
			data, _ := json.Marshal(result)
			_, err := tx.ExecContext(ctx, `INSERT INTO expert_ml_results(scan_id,result) VALUES($1,$2) ON CONFLICT(scan_id) DO UPDATE SET result=EXCLUDED.result`, result.Scan.ScanID, string(data))
			return err
		})
	default:
		return fmt.Errorf("unexpected expert event %s", e.Type)
	}
}

// applyScore записывает оценку модели и ответ языковой модели (если оценку дала
// она) в строку предупреждения. Повторный результат перезаписывает оба: ответ
// прежней оценки не остаётся рядом с новой.
func applyScore(ctx context.Context, tx *sql.Tx, scanID, version string, score events.Score) error {
	llm := llmAnswer(score)
	var llmConfidence any
	if llm.Confidence > 0 {
		llmConfidence = llm.Confidence
	}
	updated, err := tx.ExecContext(ctx, `UPDATE findings SET ml_scored=$3,ml_p_true=$4,ml_suggestion=$5,model_version=$6,
 llm_verdict=NULLIF($7,''),llm_confidence=$8,llm_guard_line=NULLIF($9,''),llm_reasoning=NULLIF($10,'') WHERE id=$1 AND scan_id=$2`,
		score.FindingID, scanID, score.Scored, score.PTrue, score.Suggestion, version,
		llm.Verdict, llmConfidence, llm.GuardLine, llm.Reasoning)
	if err != nil {
		return err
	}
	n, err := updated.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("unknown finding in model scores")
	}
	return nil
}

func (s *Service) ensureScan(ctx context.Context, req events.ScanRequest, status, message string) error {
	source := "scan"
	if req.Import != nil {
		source = "sarif-import"
	}
	final := status == "COMPLETED" || status == "PARTIAL" || status == "FAILED"
	_, err := s.R.DB.ExecContext(ctx, `INSERT INTO scans(id,repo_url,commit_sha,status,error,started_at,source,finished_at)
 VALUES($1,$2,$3,$4,NULLIF($5,''),$6,$7,CASE WHEN $8 THEN now() ELSE NULL END)
 ON CONFLICT(id) DO UPDATE SET commit_sha=CASE WHEN EXCLUDED.commit_sha<>'' THEN EXCLUDED.commit_sha ELSE scans.commit_sha END,
 status=CASE WHEN scans.finished_at IS NULL THEN EXCLUDED.status ELSE scans.status END,
 error=CASE WHEN scans.finished_at IS NULL THEN EXCLUDED.error ELSE scans.error END,
 finished_at=COALESCE(scans.finished_at,EXCLUDED.finished_at)`, req.ScanID, req.RepoURL, req.CommitSHA, status, message, req.RequestedAt, source, final)
	return err
}
