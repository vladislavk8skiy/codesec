// Package gitlab connects a self-managed GitLab instance to the event-driven module.
package gitlab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"codesec-monitor/internal/events"
	"codesec-monitor/internal/platform"
)

const Schema = `
CREATE TABLE IF NOT EXISTS gitlab_webhook_receipts (
 delivery_key TEXT PRIMARY KEY, scan_id UUID NOT NULL UNIQUE, project_id BIGINT NOT NULL,
 commit_sha TEXT NOT NULL, event_kind TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
 received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS gitlab_checks (
 project_id BIGINT NOT NULL, commit_sha TEXT NOT NULL, ref TEXT NOT NULL, context TEXT NOT NULL,
 scan_id UUID NOT NULL, requested_at TIMESTAMPTZ NOT NULL, state TEXT NOT NULL DEFAULT '', rank INT NOT NULL DEFAULT 0,
 pipeline_id BIGINT NOT NULL DEFAULT 0, description TEXT NOT NULL DEFAULT '', target_url TEXT NOT NULL DEFAULT '',
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY(project_id,commit_sha,ref,context)
);
`

type Service struct{ R *platform.Runtime }

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /webhooks/gitlab", s.webhook)
}

func (s *Service) Handle(ctx context.Context, event events.Event) error {
	var req events.ScanRequest
	switch event.Type {
	case events.ScanStarted:
		if err := json.Unmarshal(event.Data, &req); err != nil {
			return err
		}
		if err := s.updateStatus(ctx, req, "codesec/analysis", "running", "Static analysis is running", 10); err != nil {
			return err
		}
		return s.updateStatus(ctx, req, "codesec/ml", "pending", "Awaiting analysis results", 10)
	case events.AnalysisCompleted:
		var result events.AnalysisResult
		if err := json.Unmarshal(event.Data, &result); err != nil {
			return err
		}
		req = result.Scan
		state, description := "success", "Static analyzers completed; expert review remains separate"
		if result.Status != "COMPLETED" {
			state = "failed"
			description = "Static analysis is incomplete or failed"
		}
		if err := s.updateStatus(ctx, req, "codesec/analysis", state, description, 20); err != nil {
			return err
		}
		if result.Status == "FAILED" {
			return s.updateStatus(ctx, req, "codesec/ml", "skipped", "ML not requested because analysis failed", 20)
		}
		return nil
	case events.ScoreCompleted:
		var result events.ScoreResult
		if err := json.Unmarshal(event.Data, &result); err != nil {
			return err
		}
		req = result.Scan
		state, description := "success", "ML assistance completed; suggestions do not approve the change"
		if result.Status != "COMPLETED" {
			state = "failed"
			description = "ML assistance failed or unavailable"
		}
		return s.updateStatus(ctx, req, "codesec/ml", state, description, 20)
	default:
		return fmt.Errorf("unsupported GitLab integration event %q", event.Type)
	}
}

func baseURL() (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(os.Getenv("GITLAB_BASE_URL"), "/"))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("GITLAB_BASE_URL must be an HTTP(S) URL without credentials, query or fragment")
	}
	return u, nil
}

func allowedProject(id int64) bool {
	if id <= 0 {
		return false
	}
	for _, value := range strings.Split(os.Getenv("GITLAB_PROJECT_IDS"), ",") {
		value = strings.TrimSpace(value)
		if value == "*" {
			return true
		}
		if value == strconv.FormatInt(id, 10) {
			return true
		}
	}
	return false
}

func validateRepo(raw string) error {
	base, err := baseURL()
	if err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path == "" || u.Path == "/" || !strings.EqualFold(u.Host, base.Host) || u.Scheme != base.Scheme {
		return fmt.Errorf("repository URL does not belong to the configured GitLab instance")
	}
	if base.Path != "" && !strings.HasPrefix(u.Path, strings.TrimRight(base.Path, "/")+"/") {
		return fmt.Errorf("repository URL is outside the configured GitLab prefix")
	}
	return nil
}
