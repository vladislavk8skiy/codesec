package db

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/scanners"
	"github.com/google/uuid"
)

func TestInheritLabelsChronologyAndClearedDecisions(t *testing.T) {
	dsn := os.Getenv("POSTGRES_EVENT_TEST_DSN")
	if dsn == "" {
		t.Skip("dedicated real PostgreSQL test database required")
	}
	conn, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var name string
	if err = conn.QueryRow(`SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(name, "codesec_event_test_") {
		t.Fatal("refusing non-test DB")
	}
	if err = Migrate(conn); err != nil {
		t.Fatal(err)
	}
	r := NewRepository(conn)
	ctx := context.Background()
	raw, err := os.ReadFile("../sarif/testdata/clang.sarif")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	create := func(repo, id string, when time.Time) domain.Finding {
		t.Helper()
		if id == "" {
			id = uuid.NewString()
		}
		if err = r.CreateScan(ctx, domain.Scan{ID: id, RepoURL: repo, CommitSHA: "323d93b29bd89a2cb446de90c4ed4fea1764176e", Status: domain.ScanStatusCompleted, StartedAt: when}); err != nil {
			t.Fatal(err)
		}
		fs, err := scanners.FromSARIF(raw, id, "", "")
		if err != nil || len(fs) == 0 {
			t.Fatalf("real fixture: %d %v", len(fs), err)
		}
		f := fs[0]
		f.ID = uuid.NewString()
		f.CreatedAt = when
		if err = r.InsertFindings(ctx, []domain.Finding{f}); err != nil {
			t.Fatal(err)
		}
		return f
	}
	label := func(f domain.Finding, value domain.Label) {
		t.Helper()
		if err = r.SetLabel(ctx, f.ID, value, domain.LabelSourceManual, strptr("decision")); err != nil {
			t.Fatal(err)
		}
	}
	inherit := func(f domain.Finding, want int) {
		t.Helper()
		n, err := r.InheritLabels(ctx, f.ScanID)
		if err != nil || n != want {
			t.Fatalf("inherited=%d want=%d error=%v", n, want, err)
		}
	}
	get := func(f domain.Finding) domain.Finding {
		t.Helper()
		value, err := r.GetFinding(ctx, f.ID)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	t.Run("future run is excluded", func(t *testing.T) {
		repo := "future-" + uuid.NewString()
		newer := create(repo, "", at.Add(time.Hour))
		label(newer, domain.LabelTruePositive)
		older := create(repo, "", at)
		inherit(older, 0)
		if get(older).Label != domain.LabelNone {
			t.Fatal("future decision propagated backwards")
		}
	})
	t.Run("final decisions for calibration", func(t *testing.T) {
		final := func(repo string) map[string]Decision {
			t.Helper()
			d, err := r.FinalDecisions(ctx, repo)
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
		revoked := "revoked-" + uuid.NewString()
		label(create(revoked, "", at), domain.LabelTruePositive)
		label(create(revoked, "", at.Add(time.Hour)), domain.LabelUncertain)
		if d := final(revoked); len(d) != 0 {
			t.Fatalf("uncertain must revoke the earlier decision: %v", d)
		}
		wontFix := "wontfix-" + uuid.NewString()
		f := create(wontFix, "", at)
		label(f, domain.LabelWontFix)
		if d := final(wontFix); len(d) != 1 || !d[f.Fingerprint].True || d[f.Fingerprint].Analyzer != f.Analyzer {
			t.Fatalf("wont_fix must count as true: %v", d)
		}
		falseRepo := "false-" + uuid.NewString()
		f = create(falseRepo, "", at)
		label(f, domain.LabelTruePositive)
		label(create(falseRepo, "", at.Add(time.Hour)), domain.LabelFalsePositive)
		inherit(create(falseRepo, "", at.Add(2*time.Hour)), 1)
		if d := final(falseRepo); len(d) != 1 || d[f.Fingerprint].True {
			t.Fatalf("latest own decision is false, inherited labels ignored: %v", d)
		}
	})
	t.Run("clear suppresses older and inherited decisions", func(t *testing.T) {
		repo := "clear-" + uuid.NewString()
		first := create(repo, "", at)
		label(first, domain.LabelTruePositive)
		propagated := create(repo, "", at.Add(time.Hour))
		inherit(propagated, 1)
		cleared := create(repo, "", at.Add(2*time.Hour))
		label(cleared, domain.LabelNone)
		var changed time.Time
		if err = conn.QueryRow(`SELECT labeled_at FROM findings WHERE id=$1`, cleared.ID).Scan(&changed); err != nil || changed.IsZero() {
			t.Fatalf("clear decision timestamp was discarded: %v", err)
		}
		target := create(repo, "", at.Add(3*time.Hour))
		inherit(target, 0)
		if get(target).Label != domain.LabelNone {
			t.Fatal("cleared decision resurrected")
		}
		// Retrying the cleared target must not restore its own previous label.
		inherit(cleared, 0)
		manual := create(repo, "", at.Add(4*time.Hour))
		label(manual, domain.LabelFalsePositive)
		inherit(manual, 0)
		if value := get(manual); value.Label != domain.LabelFalsePositive || value.LabelSource != domain.LabelSourceManual {
			t.Fatal("manual target overwritten")
		}
	})
	t.Run("equal scan timestamps and decision timestamps are deterministic", func(t *testing.T) {
		repo := "ties-" + uuid.NewString()
		first := create(repo, "00000000-0000-4000-8000-000000000001", at)
		label(first, domain.LabelTruePositive)
		target := create(repo, "00000000-0000-4000-8000-000000000002", at)
		future := create(repo, "00000000-0000-4000-8000-000000000003", at)
		label(future, domain.LabelFalsePositive)
		inherit(target, 1)
		if get(target).Label != domain.LabelTruePositive {
			t.Fatal("equal timestamp scan order was not applied")
		}
		repo = "decision-ties-" + uuid.NewString()
		a := create(repo, "", at.Add(time.Hour))
		label(a, domain.LabelTruePositive)
		b := create(repo, "", at.Add(2*time.Hour))
		label(b, domain.LabelFalsePositive)
		if _, err = conn.Exec(`UPDATE findings SET labeled_at=$1 WHERE id IN($2,$3)`, at.Add(5*time.Hour), a.ID, b.ID); err != nil {
			t.Fatal(err)
		}
		final := create(repo, "", at.Add(3*time.Hour))
		inherit(final, 1)
		want := domain.LabelTruePositive
		if b.ID > a.ID {
			want = domain.LabelFalsePositive
		}
		if got := get(final).Label; got != want {
			t.Fatalf("equal decision timestamp: got=%s want=%s", got, want)
		}
	})
}
