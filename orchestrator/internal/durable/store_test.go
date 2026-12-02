package durable

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"codesec-monitor/internal/events"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("POSTGRES_EVENT_TEST_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_EVENT_TEST_DSN is required")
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
		t.Fatalf("refusing to mutate non-test DB %s", name)
	}
	if _, err = conn.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(`TRUNCATE event_inbox,event_outbox,event_rejections`); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestTransactionalOutboxAndDurableRejection(t *testing.T) {
	conn := testDB(t)
	ctx := context.Background()
	id := uuid.NewString()
	event, err := events.New(events.ScanStarted, "integration-test", id, "start", events.ScanRequest{ScanID: id, RepoURL: "https://github.com/antirez/kilo", CommitSHA: "323d93b29bd89a2cb446de90c4ed4fea1764176e", RequestedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	aborted := errors.New("abort business transaction")
	err = Transaction(ctx, conn, func(tx *sql.Tx) error {
		if err := Enqueue(ctx, tx, event); err != nil {
			return err
		}
		return aborted
	})
	if !errors.Is(err, aborted) {
		t.Fatal(err)
	}
	var count int
	if err = conn.QueryRow(`SELECT count(*) FROM event_outbox`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rolled back event persisted: %d, %v", count, err)
	}
	if err = Transaction(ctx, conn, func(tx *sql.Tx) error { return Enqueue(ctx, tx, event) }); err != nil {
		t.Fatal(err)
	}
	if err = Enqueue(ctx, conn, event); err != nil {
		t.Fatal(err)
	}
	if err = conn.QueryRow(`SELECT count(*) FROM event_outbox`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("duplicate event persisted: %d, %v", count, err)
	}
	if err = Accept(ctx, conn, event.Type, event); err != nil {
		t.Fatal(err)
	}
	if err = Accept(ctx, conn, event.Type, event); err != nil {
		t.Fatal(err)
	}
	if err = conn.QueryRow(`SELECT count(*) FROM event_inbox`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("duplicate inbox persisted: %d, %v", count, err)
	}
	raw, err := os.ReadFile("../sarif/testdata/clang.sarif")
	if err != nil {
		t.Fatal(err)
	}
	// A SARIF document is not an event envelope: retain the actual bytes for diagnosis.
	if err = RejectRecord(ctx, conn, event.Type, 0, 10, raw, errors.New("not an event envelope")); err != nil {
		t.Fatal(err)
	}
	if err = RejectRecord(ctx, conn, event.Type, 0, 10, raw, errors.New("replayed rejected record")); err != nil {
		t.Fatal(err)
	}
	if err = conn.QueryRow(`SELECT count(*) FROM event_rejections`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("rejection replay duplicated: %d, %v", count, err)
	}
}

func TestExpiredInboxLeaseIsRecovered(t *testing.T) {
	conn := testDB(t)
	ctx := context.Background()
	id := uuid.NewString()
	event, err := events.New(events.ScanStarted, "integration-test", id, "lease", events.ScanRequest{ScanID: id, RepoURL: "https://github.com/antirez/kilo", CommitSHA: "323d93b29bd89a2cb446de90c4ed4fea1764176e", RequestedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err = Accept(ctx, conn, event.Type, event); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(`CREATE TABLE IF NOT EXISTS test_applied_events(id UUID PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(`UPDATE event_inbox SET state='processing',attempts=1,locked_until=now()-interval '1 second',lock_token=$2 WHERE id=$1`, event.ID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	jobCtx, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		Process(jobCtx, conn, func(c context.Context, e events.Event) error {
			_, err := conn.ExecContext(c, `INSERT INTO test_applied_events(id) VALUES($1) ON CONFLICT DO NOTHING`, e.ID)
			return err
		})
	}()
	deadline := time.Now().Add(5 * time.Second)
	var state string
	for time.Now().Before(deadline) {
		if err = conn.QueryRow(`SELECT state FROM event_inbox WHERE id=$1`, event.ID).Scan(&state); err != nil {
			cancel()
			t.Fatal(err)
		}
		if state == "done" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-finished:
	case <-time.After(6 * time.Second):
		t.Fatal("inbox processor did not stop")
	}
	if state != "done" {
		t.Fatalf("expired job not completed: %s", state)
	}
	var attempts, count int
	if err = conn.QueryRow(`SELECT attempts FROM event_inbox WHERE id=$1`, event.ID).Scan(&attempts); err != nil || attempts != 2 {
		t.Fatalf("reclaimed job attempts: %d %v", attempts, err)
	}
	if err = conn.QueryRow(`SELECT count(*) FROM test_applied_events WHERE id=$1`, event.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("business application not persisted: %d %v", count, err)
	}
}

func TestWaitingDependencyDoesNotConsumeAttempts(t *testing.T) {
	conn := testDB(t)
	ctx := context.Background()
	for _, old := range []bool{false, true} {
		if _, err := conn.Exec(`TRUNCATE event_inbox`); err != nil {
			t.Fatal(err)
		}
		id := uuid.NewString()
		event, err := events.New(events.ScanStarted, "integration-test", id, "wait", events.ScanRequest{ScanID: id, RepoURL: "https://github.com/antirez/kilo", CommitSHA: "323d93b29bd89a2cb446de90c4ed4fea1764176e", RequestedAt: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
		if err = Accept(ctx, conn, event.Type, event); err != nil {
			t.Fatal(err)
		}
		if old {
			if _, err = conn.Exec(`UPDATE event_inbox SET received_at=now()-interval '25 hours' WHERE id=$1`, event.ID); err != nil {
				t.Fatal(err)
			}
		}
		jobCtx, cancel := context.WithCancel(ctx)
		finished := make(chan struct{})
		calls := make(chan struct{}, 8)
		go func() {
			defer close(finished)
			Process(jobCtx, conn, func(context.Context, events.Event) error {
				calls <- struct{}{}
				return Wait(errors.New("projection is not ready"))
			})
		}()
		select {
		case <-calls:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("handler not called")
		}
		var state string
		var attempts int
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if err = conn.QueryRow(`SELECT state,attempts FROM event_inbox WHERE id=$1`, event.ID).Scan(&state, &attempts); err != nil {
				cancel()
				t.Fatal(err)
			}
			if state != "processing" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		<-finished
		want := "pending"
		if old {
			want = "dead"
		}
		if state != want || attempts != 0 {
			t.Fatalf("old=%v: state %s attempts %d", old, state, attempts)
		}
	}
}
