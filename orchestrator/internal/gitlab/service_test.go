package gitlab

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"codesec-monitor/internal/db"
	"codesec-monitor/internal/events"
	"codesec-monitor/internal/platform"
	"github.com/google/uuid"
)

func TestWebhookAuthentication(t *testing.T) {
	t.Setenv("GITLAB_WEBHOOK_SIGNING_KEY", "")
	t.Setenv("GITLAB_WEBHOOK_SECRET", "")
	header := http.Header{}
	if err := authenticateWebhook(header, nil, time.Now()); err == nil {
		t.Fatal("unconfigured authentication accepted")
	}
	t.Setenv("GITLAB_WEBHOOK_SECRET", "test-only-secret")
	header.Set("X-Gitlab-Token", "incorrect")
	if err := authenticateWebhook(header, nil, time.Now()); err == nil {
		t.Fatal("incorrect secret accepted")
	}
	header.Set("X-Gitlab-Token", "test-only-secret")
	if err := authenticateWebhook(header, nil, time.Now()); err != nil {
		t.Fatal(err)
	}

	key := []byte("0123456789abcdef0123456789abcdef")
	t.Setenv("GITLAB_WEBHOOK_SIGNING_KEY", "whsec_"+base64.StdEncoding.EncodeToString(key))
	if err := authenticateWebhook(header, nil, time.Now()); err == nil {
		t.Fatal("configured signing was bypassed with the legacy token")
	}
	now := time.Now().UTC().Truncate(time.Second)
	header.Set("webhook-id", "authentication-test")
	header.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
	body := []byte(`{}`)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(header.Get("webhook-id") + "." + header.Get("webhook-timestamp") + "."))
	_, _ = mac.Write(body)
	header.Set("webhook-signature", "v1,incorrect v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	if err := authenticateWebhook(header, body, now); err != nil {
		t.Fatal(err)
	}
	if err := authenticateWebhook(header, []byte(`[]`), now); err == nil {
		t.Fatal("modified body accepted")
	}
	if err := authenticateWebhook(header, body, now.Add(6*time.Minute)); err == nil {
		t.Fatal("expired signature accepted")
	}
}

// This check deliberately uses an actual GitLab and a separate PostgreSQL DB.
// No HTTP stand-ins are used. Missing external configuration skips the test.
func TestActualGitLabStatusOrdering(t *testing.T) {
	dsn := os.Getenv("GITLAB_TEST_DSN")
	project, err := strconv.ParseInt(os.Getenv("GITLAB_TEST_PROJECT_ID"), 10, 64)
	sha, ref, repo := os.Getenv("GITLAB_TEST_COMMIT_SHA"), os.Getenv("GITLAB_TEST_REF"), os.Getenv("GITLAB_TEST_REPO_URL")
	if dsn == "" || err != nil || project < 1 || sha == "" || ref == "" || repo == "" || os.Getenv("GITLAB_TOKEN") == "" {
		t.Skip("real GitLab and dedicated GITLAB_TEST_DSN are not configured")
	}
	t.Setenv("GITLAB_PROJECT_IDS", strconv.FormatInt(project, 10))
	conn, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	s := &Service{R: &platform.Runtime{DB: conn}}
	scan := uuid.NewString()
	name := "codesec/integration-test-" + scan
	req := events.ScanRequest{ScanID: scan, RepoURL: repo, CommitSHA: sha, RequestedAt: time.Now().UTC(), GitLab: &events.GitLabRef{ProjectID: project, Ref: ref}}
	ctx := context.Background()
	if err = s.updateStatus(ctx, req, name, "success", "Integration ordering verification", 20); err != nil {
		t.Fatal(err)
	}
	if err = s.updateStatus(ctx, req, name, "running", "Late pending must not overwrite success", 10); err != nil {
		t.Fatal(err)
	}
	var state string
	var rank int
	if err = conn.QueryRow(`SELECT state,rank FROM gitlab_checks WHERE project_id=$1 AND commit_sha=$2 AND ref=$3 AND context=$4`, project, sha, ref, name).Scan(&state, &rank); err != nil {
		t.Fatal(err)
	}
	if state != "success" || rank != 20 {
		t.Fatalf("late event overwrote check: %s rank=%d", state, rank)
	}
	base, err := baseURL()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := base.String() + "/api/v4/projects/" + strconv.FormatInt(project, 10) + "/repository/commits/" + sha + "/statuses?all=true&per_page=100&ref=" + url.QueryEscape(ref)
	request, _ := http.NewRequest(http.MethodGet, endpoint, nil)
	request.Header.Set("PRIVATE-TOKEN", os.Getenv("GITLAB_TOKEN"))
	client := &http.Client{Timeout: 30 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("actual GitLab statuses: HTTP %d", response.StatusCode)
	}
	var statuses []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if err = json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&statuses); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, status := range statuses {
		if status.Name == name {
			found = true
			if status.Status != "success" {
				t.Fatalf("actual GitLab status overwritten: %s", status.Status)
			}
			break
		}
	}
	if !found {
		t.Fatal("actual GitLab did not record the test check")
	}
}
