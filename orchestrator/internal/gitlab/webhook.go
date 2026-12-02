package gitlab

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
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
	"github.com/google/uuid"
)

type project struct {
	ID         int64  `json:"id"`
	GitHTTPURL string `json:"git_http_url"`
	HTTPURL    string `json:"http_url"`
	URL        string `json:"url"`
}

func (p project) repoURL() string {
	if p.GitHTTPURL != "" {
		return p.GitHTTPURL
	}
	if p.HTTPURL != "" {
		return p.HTTPURL
	}
	return p.URL
}

type webhookPayload struct {
	ObjectKind string  `json:"object_kind"`
	ProjectID  int64   `json:"project_id"`
	Ref        string  `json:"ref"`
	After      string  `json:"after"`
	Project    project `json:"project"`
	Repository project `json:"repository"`
	Attributes struct {
		IID             int     `json:"iid"`
		Action          string  `json:"action"`
		State           string  `json:"state"`
		SourceProjectID int64   `json:"source_project_id"`
		TargetProjectID int64   `json:"target_project_id"`
		SourceBranch    string  `json:"source_branch"`
		Source          project `json:"source"`
		LastCommit      struct {
			ID string `json:"id"`
		} `json:"last_commit"`
	} `json:"object_attributes"`
}

func authenticateWebhook(h http.Header, body []byte, now time.Time) error {
	if key := os.Getenv("GITLAB_WEBHOOK_SIGNING_KEY"); key != "" {
		rawKey, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(key, "whsec_"))
		if err != nil || len(rawKey) != 32 {
			return fmt.Errorf("invalid configured webhook signing key")
		}
		id, timestamp := h.Get("webhook-id"), h.Get("webhook-timestamp")
		ts, err := strconv.ParseInt(timestamp, 10, 64)
		if id == "" || err != nil || now.Sub(time.Unix(ts, 0)) > 5*time.Minute || time.Unix(ts, 0).Sub(now) > 5*time.Minute {
			return fmt.Errorf("missing or expired signed webhook timestamp")
		}
		mac := hmac.New(sha256.New, rawKey)
		_, _ = mac.Write([]byte(id + "." + timestamp + "."))
		_, _ = mac.Write(body)
		expected := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		for _, signature := range strings.Fields(h.Get("webhook-signature")) {
			if subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1 {
				return nil
			}
		}
		return fmt.Errorf("webhook signature mismatch")
	}
	secret := os.Getenv("GITLAB_WEBHOOK_SECRET")
	if secret == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(h.Get("X-Gitlab-Token"))) != 1 {
		return fmt.Errorf("webhook authentication failed")
	}
	return nil
}

func (s *Service) webhook(w http.ResponseWriter, r *http.Request) {
	base, err := baseURL()
	if err != nil {
		platform.JSON(w, 503, map[string]string{"error": err.Error()})
		return
	}
	if os.Getenv("GITLAB_WEBHOOK_SIGNING_KEY") == "" && os.Getenv("GITLAB_WEBHOOK_SECRET") == "" {
		platform.JSON(w, 503, map[string]string{"error": "webhook authentication is not configured"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<20))
	if err != nil {
		platform.JSON(w, 400, map[string]string{"error": "invalid webhook body"})
		return
	}
	if err = authenticateWebhook(r.Header, body, time.Now()); err != nil {
		platform.JSON(w, 401, map[string]string{"error": "webhook authentication failed"})
		return
	}
	if instance := r.Header.Get("X-Gitlab-Instance"); instance != "" {
		u, e := url.Parse(instance)
		if e != nil || !strings.EqualFold(u.Host, base.Host) || u.Scheme != base.Scheme {
			platform.JSON(w, 403, map[string]string{"error": "unexpected GitLab instance"})
			return
		}
	}
	id := r.Header.Get("webhook-id")
	if id == "" {
		id = r.Header.Get("Idempotency-Key")
	}
	if id == "" {
		id = r.Header.Get("X-Gitlab-Event-UUID")
	}
	if id == "" || len(id) > 256 {
		platform.JSON(w, 400, map[string]string{"error": "stable webhook delivery id is required"})
		return
	}
	var payload webhookPayload
	if err = json.Unmarshal(body, &payload); err != nil {
		platform.JSON(w, 400, map[string]string{"error": "invalid webhook JSON"})
		return
	}
	req, ignored, err := requestFromPayload(payload, r.Header.Get("X-Gitlab-Event"))
	if err != nil {
		platform.JSON(w, 403, map[string]string{"error": err.Error()})
		return
	}
	if ignored {
		platform.JSON(w, 202, map[string]string{"status": "ignored"})
		return
	}
	deliveryKey := base.String() + "|" + id
	req.ScanID = uuid.NewSHA1(uuid.NameSpaceURL, []byte(deliveryKey)).String()
	req.RequestedAt = time.Now().UTC()
	// GitLab redelivery reserializes JSON. Authenticate the original bytes above,
	// but compare a canonical representation when deduplicating the delivery.
	var semantic any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err = decoder.Decode(&semantic); err != nil {
		platform.JSON(w, 400, map[string]string{"error": "invalid webhook JSON"})
		return
	}
	canonical, err := json.Marshal(semantic)
	if err != nil {
		platform.JSON(w, 400, map[string]string{"error": "invalid webhook JSON"})
		return
	}
	checksum := sha256.Sum256(canonical)
	hash := hex.EncodeToString(checksum[:])
	err = durable.Transaction(r.Context(), s.R.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(r.Context(), `INSERT INTO gitlab_webhook_receipts(delivery_key,scan_id,project_id,commit_sha,event_kind,payload_sha256) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(delivery_key) DO NOTHING`, deliveryKey, req.ScanID, req.GitLab.ProjectID, req.CommitSHA, payload.ObjectKind, hash)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			var priorHash string
			if err = tx.QueryRowContext(r.Context(), `SELECT payload_sha256 FROM gitlab_webhook_receipts WHERE delivery_key=$1`, deliveryKey).Scan(&priorHash); err != nil {
				return err
			}
			if priorHash != hash {
				return fmt.Errorf("delivery id reused with different payload")
			}
			return nil
		}
		e, err := events.New(events.ScanRequested, "gitlab", req.ScanID, "request", req)
		if err != nil {
			return err
		}
		return durable.Enqueue(r.Context(), tx, e)
	})
	if err != nil {
		platform.JSON(w, 503, map[string]string{"error": "could not persist webhook"})
		return
	}
	platform.JSON(w, 202, map[string]string{"status": "accepted", "scan_id": req.ScanID})
}

func requestFromPayload(p webhookPayload, eventHeader string) (events.ScanRequest, bool, error) {
	if p.ObjectKind != "push" && p.ObjectKind != "merge_request" {
		return events.ScanRequest{}, true, nil
	}
	if p.Project.ID <= 0 || !allowedProject(p.Project.ID) {
		return events.ScanRequest{}, false, fmt.Errorf("project is not enabled for monitoring")
	}
	req := events.ScanRequest{RepoURL: p.Project.repoURL(), GitLab: &events.GitLabRef{ProjectID: p.Project.ID}}
	switch p.ObjectKind {
	case "push":
		if eventHeader != "Push Hook" {
			return events.ScanRequest{}, false, fmt.Errorf("event header does not match push payload")
		}
		if p.ProjectID != 0 && p.ProjectID != p.Project.ID {
			return events.ScanRequest{}, false, fmt.Errorf("project id mismatch")
		}
		if strings.Trim(p.After, "0") == "" {
			return events.ScanRequest{}, true, nil
		}
		if !strings.HasPrefix(p.Ref, "refs/heads/") {
			return events.ScanRequest{}, true, nil
		}
		req.CommitSHA = p.After
		req.GitLab.Ref = strings.TrimPrefix(p.Ref, "refs/heads/")
		if req.RepoURL == "" {
			req.RepoURL = p.Repository.repoURL()
		}
	case "merge_request":
		if eventHeader != "Merge Request Hook" {
			return events.ScanRequest{}, false, fmt.Errorf("event header does not match MR payload")
		}
		a := p.Attributes
		if a.State != "opened" || (a.Action != "open" && a.Action != "reopen" && a.Action != "update") {
			return events.ScanRequest{}, true, nil
		}
		if a.IID <= 0 || a.TargetProjectID != p.Project.ID || a.SourceProjectID <= 0 || !allowedProject(a.SourceProjectID) {
			return events.ScanRequest{}, false, fmt.Errorf("merge request project mismatch or source project is not enabled")
		}
		if a.Source.ID != 0 && a.Source.ID != a.SourceProjectID {
			return events.ScanRequest{}, false, fmt.Errorf("source project id mismatch")
		}
		req.GitLab = &events.GitLabRef{ProjectID: a.SourceProjectID, Ref: a.SourceBranch, MergeRequest: a.IID}
		req.CommitSHA = a.LastCommit.ID
		if a.Source.repoURL() != "" {
			req.RepoURL = a.Source.repoURL()
		} else if a.SourceProjectID != p.Project.ID {
			return events.ScanRequest{}, false, fmt.Errorf("source repository URL is required for fork MR")
		}
	default:
		return events.ScanRequest{}, true, nil
	}
	if !source.ValidCommit(req.CommitSHA) || req.GitLab.Ref == "" {
		return events.ScanRequest{}, false, fmt.Errorf("exact commit and branch are required")
	}
	if err := validateRepo(req.RepoURL); err != nil {
		return events.ScanRequest{}, false, err
	}
	return req, false, nil
}
