package gitlab

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"codesec-monitor/internal/durable"
	"codesec-monitor/internal/events"
	"codesec-monitor/internal/platform"
	"codesec-monitor/internal/source"
)

func (s *Service) updateStatus(ctx context.Context, req events.ScanRequest, name, state, description string, rank int) error {
	if req.GitLab == nil {
		return nil
	}
	if !allowedProject(req.GitLab.ProjectID) || !source.ValidCommit(req.CommitSHA) || req.GitLab.Ref == "" {
		return fmt.Errorf("invalid GitLab check reference")
	}
	if err := validateRepo(req.RepoURL); err != nil {
		return err
	}
	base, err := baseURL()
	if err != nil {
		return err
	}
	token := os.Getenv("GITLAB_TOKEN")
	if token == "" {
		return fmt.Errorf("GITLAB_TOKEN is required to publish commit statuses")
	}
	if req.RequestedAt.IsZero() {
		return fmt.Errorf("check request timestamp is required")
	}
	requestedAt := req.RequestedAt.UTC().Truncate(time.Microsecond)
	target := strings.TrimRight(platform.Env("EXPERT_BASE_URL", "http://localhost:8080"), "/") + "/ui/scans/" + req.ScanID
	return durable.Transaction(ctx, s.R.DB, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO gitlab_checks(project_id,commit_sha,ref,context,scan_id,requested_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, req.GitLab.ProjectID, req.CommitSHA, req.GitLab.Ref, name, req.ScanID, requestedAt)
		if err != nil {
			return err
		}
		var previousScan, previousState string
		var previousAt time.Time
		var previousRank int
		var pipeline int64
		err = tx.QueryRowContext(ctx, `SELECT scan_id,requested_at,state,rank,pipeline_id FROM gitlab_checks WHERE project_id=$1 AND commit_sha=$2 AND ref=$3 AND context=$4 FOR UPDATE`, req.GitLab.ProjectID, req.CommitSHA, req.GitLab.Ref, name).Scan(&previousScan, &previousAt, &previousState, &previousRank, &pipeline)
		if err != nil {
			return err
		}
		if previousScan == req.ScanID {
			if previousRank > rank || (previousRank == rank && previousState == state) {
				return nil
			}
		} else {
			if requestedAt.Before(previousAt) || (requestedAt.Equal(previousAt) && req.ScanID < previousScan) {
				return nil
			}
			pipeline = 0
		}
		form := url.Values{"state": {state}, "name": {name}, "ref": {req.GitLab.Ref}, "target_url": {target}, "description": {description}}
		if pipeline > 0 {
			form.Set("pipeline_id", strconv.FormatInt(pipeline, 10))
		}
		endpoint := strings.TrimRight(base.String(), "/") + "/api/v4/projects/" + strconv.FormatInt(req.GitLab.ProjectID, 10) + "/statuses/" + req.CommitSHA
		callCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		request, err := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		request.Header.Set("PRIVATE-TOKEN", token)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		client := &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("GitLab API redirects are not followed") }}
		response, err := client.Do(request)
		if err != nil {
			return fmt.Errorf("GitLab status delivery: %w", err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil {
			return err
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return fmt.Errorf("GitLab status delivery returned HTTP %d", response.StatusCode)
		}
		var posted struct {
			PipelineID int64 `json:"pipeline_id"`
		}
		if err = json.Unmarshal(body, &posted); err != nil {
			return fmt.Errorf("GitLab status response: %w", err)
		}
		if posted.PipelineID > 0 {
			pipeline = posted.PipelineID
		}
		_, err = tx.ExecContext(ctx, `UPDATE gitlab_checks SET scan_id=$5,requested_at=$6,state=$7,rank=$8,pipeline_id=$9,description=$10,target_url=$11,updated_at=now() WHERE project_id=$1 AND commit_sha=$2 AND ref=$3 AND context=$4`, req.GitLab.ProjectID, req.CommitSHA, req.GitLab.Ref, name, req.ScanID, requestedAt, state, rank, pipeline, description, target)
		return err
	})
}
