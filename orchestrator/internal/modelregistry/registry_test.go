package modelregistry

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/events"
	"codesec-monitor/internal/platform"
)

func TestFeedbackFilterByRepo(t *testing.T) {
	dsn := os.Getenv("POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_TEST_DSN не задан")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "test_registry_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	db, err := sql.Open("postgres", dsn+sep+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	g := &Registry{R: &platform.Runtime{DB: db}}
	ctx := context.Background()
	for _, repo := range []string{"https://a.example/x.git", "https://b.example/y.git", "https://a.example/x.git"} {
		e, err := events.New("expert.label.changed", "expert", uuid.NewString(), "k", events.Feedback{
			FindingID: uuid.NewString(), ScanID: uuid.NewString(), Fingerprint: "fp", RepoURL: repo,
			Label: domain.LabelTruePositive, Revision: 1, ChangedAt: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
		if err := g.Handle(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("REGISTRY_READ_TOKEN", "r")
	mux := http.NewServeMux()
	g.Register(mux)
	count := func(query string) int {
		req := httptest.NewRequest("GET", "/feedback"+query, nil)
		req.Header.Set("Authorization", "Bearer r")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body)
		}
		var out []json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return len(out)
	}
	if n := count(""); n != 3 {
		t.Fatalf("all = %d", n)
	}
	if n := count("?repo=" + url.QueryEscape("https://a.example/x.git")); n != 2 {
		t.Fatalf("repo a = %d", n)
	}
	if n := count("?repo=none"); n != 0 {
		t.Fatalf("unknown repo = %d", n)
	}
}
