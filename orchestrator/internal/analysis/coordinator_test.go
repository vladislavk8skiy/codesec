package analysis

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"codesec-monitor/internal/artifacts"
	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/durable"
	"codesec-monitor/internal/events"
	"codesec-monitor/internal/platform"
	"codesec-monitor/internal/scanners"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/minio/minio-go/v7"
)

func analysisRuntime(t *testing.T) *platform.Runtime {
	t.Helper()
	dsn := os.Getenv("POSTGRES_EVENT_TEST_DSN")
	endpoint := os.Getenv("S3_TEST_ENDPOINT")
	if dsn == "" || endpoint == "" {
		t.Skip("real PostgreSQL and S3 test configuration required")
	}
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var name string
	if err = conn.QueryRow(`SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(name, "codesec_event_test_") {
		t.Fatalf("refusing non-test DB %s", name)
	}
	if _, err = conn.Exec(durable.Schema + Schema); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(`TRUNCATE analysis_runs,event_inbox,event_outbox,event_rejections CASCADE`); err != nil {
		t.Fatal(err)
	}
	store, err := artifacts.New(endpoint, os.Getenv("S3_TEST_ACCESS_KEY"), os.Getenv("S3_TEST_SECRET_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Ensure(context.Background(), "analyzer-results"); err != nil {
		t.Fatal(err)
	}
	return &platform.Runtime{DB: conn, Objects: store, Role: "coordinator-test"}
}
func realArtifacts(t *testing.T, r *platform.Runtime, scan string) (events.Artifact, events.Artifact) {
	t.Helper()
	t.Cleanup(func() {
		for object := range r.Objects.Client.ListObjects(context.Background(), "analyzer-results", minio.ListObjectsOptions{Prefix: scan + "/", Recursive: true}) {
			if object.Err != nil {
				t.Errorf("list test artifacts: %v", object.Err)
				break
			}
			if err := r.Objects.Client.RemoveObject(context.Background(), "analyzer-results", object.Key, minio.RemoveObjectOptions{}); err != nil {
				t.Errorf("remove test artifact: %v", err)
			}
		}
	})
	raw, err := os.ReadFile("../sarif/testdata/clang.sarif")
	if err != nil {
		t.Fatal(err)
	}
	report, err := r.Objects.Put(context.Background(), "analyzer-results", scan+"/fixture", "analyzer-sarif", "application/sarif+json", raw)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := scanners.FromSARIF(raw, scan, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for i := range findings {
		findings[i].ID = uuid.NewSHA1(uuid.NameSpaceOID, []byte(scan+":"+findings[i].Fingerprint)).String()
		findings[i].Analyzer = "clang"
	}
	data, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := r.Objects.Put(context.Background(), "analyzer-results", scan+"/normalized", "normalized-findings", "application/json", data)
	if err != nil {
		t.Fatal(err)
	}
	return report, canonical
}
func testRequest() events.ScanRequest {
	return events.ScanRequest{ScanID: uuid.NewString(), RepoURL: "https://github.com/antirez/kilo", CommitSHA: "323d93b29bd89a2cb446de90c4ed4fea1764176e", RequestedAt: time.Now().UTC(), Analyzers: []string{"clang", "semgrep"}}
}
func dispatch(t *testing.T, r *platform.Runtime, kind, scan, key string, body any) error {
	t.Helper()
	event, err := events.New(kind, "integration-test", scan, key, body)
	if err != nil {
		t.Fatal(err)
	}
	return Coordinator(r)(context.Background(), event)
}

func TestSARIFImportReplay(t *testing.T) {
	r := analysisRuntime(t)
	request := testRequest()
	request.CommitSHA = ""
	report, _ := realArtifacts(t, r, request.ScanID)
	request.Import = &report
	if err := dispatch(t, r, events.ScanRequested, request.ScanID, "request", request); err != nil {
		t.Fatal(err)
	}
	if err := dispatch(t, r, events.ScanRequested, request.ScanID, "request", request); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := r.DB.QueryRow(`SELECT count(*) FROM analysis_runs`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("scan duplicated: %d %v", count, err)
	}
	if err := r.DB.QueryRow(`SELECT count(*) FROM event_outbox`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("completion/scoring events: %d %v", count, err)
	}
	var payload []byte
	if err := r.DB.QueryRow(`SELECT payload FROM event_outbox WHERE topic=$1`, events.AnalysisCompleted).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var event events.Event
	var result events.AnalysisResult
	if err := json.Unmarshal(payload, &event); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(event.Data, &result); err != nil {
		t.Fatal(err)
	}
	data, err := r.Objects.Get(context.Background(), result.Findings)
	if err != nil {
		t.Fatal(err)
	}
	var findings []domain.Finding
	if err = json.Unmarshal(data, &findings); err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("actual fixture warnings disappeared")
	}
}

func TestUnknownTaskDoesNotCompleteScan(t *testing.T) {
	r := analysisRuntime(t)
	request := testRequest()
	if err := dispatch(t, r, events.ScanRequested, request.ScanID, "request", request); err != nil {
		t.Fatal(err)
	}
	report, canonical := realArtifacts(t, r, request.ScanID)
	result := events.AnalyzerResult{Job: events.AnalyzerJob{Scan: request, TaskID: uuid.NewString(), Analyzer: "clang"}, Status: "COMPLETED", Reports: []events.Artifact{report}, Findings: canonical, FinishedAt: time.Now().UTC()}
	err := dispatch(t, r, events.AnalyzerCompleted, request.ScanID, "unknown", result)
	var rejected durable.Permanent
	if !errors.As(err, &rejected) {
		t.Fatalf("unknown task not rejected: %v", err)
	}
	var count int
	if err = r.DB.QueryRow(`SELECT count(*) FROM analysis_tasks WHERE result IS NOT NULL`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unknown task changed plan: %d %v", count, err)
	}
}

func TestPartialScanAfterMissingAnalyzerDeadline(t *testing.T) {
	r := analysisRuntime(t)
	request := testRequest()
	if err := dispatch(t, r, events.ScanRequested, request.ScanID, "request", request); err != nil {
		t.Fatal(err)
	}
	report, canonical := realArtifacts(t, r, request.ScanID)
	var task string
	if err := r.DB.QueryRow(`SELECT id FROM analysis_tasks WHERE scan_id=$1 AND analyzer='clang'`, request.ScanID).Scan(&task); err != nil {
		t.Fatal(err)
	}
	result := events.AnalyzerResult{Job: events.AnalyzerJob{Scan: request, TaskID: task, Analyzer: "clang"}, Status: "COMPLETED", Reports: []events.Artifact{report}, Findings: canonical, FinishedAt: time.Now().UTC()}
	if err := dispatch(t, r, events.AnalyzerCompleted, request.ScanID, task, result); err != nil {
		t.Fatal(err)
	}
	if _, err := r.DB.Exec(`UPDATE analysis_tasks SET deadline_at=now()-interval '1 second' WHERE scan_id=$1 AND analyzer='semgrep'`, request.ScanID); err != nil {
		t.Fatal(err)
	}
	if err := RecoverOnce(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := r.DB.QueryRow(`SELECT state FROM analysis_runs WHERE id=$1`, request.ScanID).Scan(&state); err != nil || state != "PARTIAL" {
		t.Fatalf("missing analyzer not represented as partial: %s %v", state, err)
	}
	var count int
	if err := r.DB.QueryRow(`SELECT count(*) FROM event_outbox WHERE topic=$1`, events.AnalysisCompleted).Scan(&count); err != nil || count != 1 {
		t.Fatalf("completion publication: %d %v", count, err)
	}
	if err := dispatch(t, r, events.AnalyzerCompleted, request.ScanID, task, result); err != nil {
		t.Fatal(err)
	}
	if err := RecoverOnce(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err := r.DB.QueryRow(`SELECT count(*) FROM event_outbox WHERE topic=$1`, events.AnalysisCompleted).Scan(&count); err != nil || count != 1 {
		t.Fatalf("replayed completion duplicated: %d %v", count, err)
	}
}

func TestAllTaskDeadlinesProduceFailedScanAndEmptyArray(t *testing.T) {
	r := analysisRuntime(t)
	request := testRequest()
	realArtifacts(t, r, request.ScanID) // registers cleanup of the scan's artifact prefix
	if err := dispatch(t, r, events.ScanRequested, request.ScanID, "request", request); err != nil {
		t.Fatal(err)
	}
	if _, err := r.DB.Exec(`UPDATE analysis_tasks SET deadline_at=now()-interval '1 second' WHERE scan_id=$1`, request.ScanID); err != nil {
		t.Fatal(err)
	}
	if err := RecoverOnce(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	var payload []byte
	if err := r.DB.QueryRow(`SELECT payload FROM event_outbox WHERE topic=$1`, events.AnalysisCompleted).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var event events.Event
	var result events.AnalysisResult
	if err := json.Unmarshal(payload, &event); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(event.Data, &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != "FAILED" {
		t.Fatalf("all missing analyzers reported %s", result.Status)
	}
	raw, err := r.Objects.Get(context.Background(), result.Findings)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "[]" {
		t.Fatalf("empty findings must be JSON array: %s", raw)
	}
	var scores int
	if err = r.DB.QueryRow(`SELECT count(*) FROM event_outbox WHERE topic=$1`, events.ScoreRequested).Scan(&scores); err != nil || scores != 0 {
		t.Fatalf("failed scan sent to scoring: %d %v", scores, err)
	}
}

func TestInvalidKnownTaskFindingsFailImmediately(t *testing.T) {
	r := analysisRuntime(t)
	request := testRequest()
	request.Analyzers = []string{"clang"}
	if err := dispatch(t, r, events.ScanRequested, request.ScanID, "request", request); err != nil {
		t.Fatal(err)
	}
	realArtifacts(t, r, request.ScanID) // cleanup includes the failed aggregate artifact
	// Use real parser output from a different scan, not invented warning content.
	other := testRequest()
	report, canonical := realArtifacts(t, r, other.ScanID)
	var task string
	if err := r.DB.QueryRow(`SELECT id FROM analysis_tasks WHERE scan_id=$1`, request.ScanID).Scan(&task); err != nil {
		t.Fatal(err)
	}
	result := events.AnalyzerResult{Job: events.AnalyzerJob{Scan: request, TaskID: task, Analyzer: "clang"}, Status: "COMPLETED", Reports: []events.Artifact{report}, Findings: canonical, FinishedAt: time.Now().UTC()}
	if err := dispatch(t, r, events.AnalyzerCompleted, request.ScanID, "result", result); err != nil {
		t.Fatal(err)
	}
	var state, status, message string
	if err := r.DB.QueryRow(`SELECT r.state,t.result->>'status',t.result->>'error' FROM analysis_runs r JOIN analysis_tasks t ON t.scan_id=r.id WHERE r.id=$1`, request.ScanID).Scan(&state, &status, &message); err != nil {
		t.Fatal(err)
	}
	if state != "FAILED" || status != "FAILED" || !strings.Contains(message, "finding scan mismatch") {
		t.Fatalf("invalid result remained unfinished: state=%s task=%s error=%s", state, status, message)
	}
	if err := RecoverOnce(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	var scored int
	if err := r.DB.QueryRow(`SELECT count(*) FROM event_outbox WHERE topic=$1`, events.ScoreRequested).Scan(&scored); err != nil || scored != 0 {
		t.Fatalf("invalid analysis sent for scoring: %d %v", scored, err)
	}
}
