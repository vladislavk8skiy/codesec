package messaging

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"codesec-monitor/internal/durable"
	"codesec-monitor/internal/events"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/segmentio/kafka-go"
)

func TestMalformedRecordDoesNotBlockNextEvent(t *testing.T) {
	dsn := os.Getenv("POSTGRES_EVENT_TEST_DSN")
	brokers := os.Getenv("KAFKA_EVENT_TEST_BROKERS")
	if dsn == "" || brokers == "" {
		t.Skip("dedicated real PostgreSQL/Kafka test infrastructure required")
	}
	if !strings.HasPrefix(brokers, "codesec-event-test-") {
		t.Fatal("refusing to inject rejected records into a non-test broker")
	}
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var database string
	if err = conn.QueryRow(`SELECT current_database()`).Scan(&database); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(database, "codesec_event_test_") {
		t.Fatal("non-test database")
	}
	if _, err = conn.Exec(durable.Schema + `TRUNCATE event_inbox,event_outbox,event_rejections;`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	bus := New(strings.Split(brokers, ","))
	defer bus.Close()
	deadline := time.Now().Add(25 * time.Second)
	for {
		err = bus.Init(ctx)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
	}
	raw, err := os.ReadFile("../sarif/testdata/clang.sarif")
	if err != nil {
		t.Fatal(err)
	}
	scan := uuid.NewString()
	writer := &kafka.Writer{Balancer: &kafka.Hash{}, Addr: kafka.TCP(strings.Split(brokers, ",")...), RequiredAcks: kafka.RequireAll, WriteTimeout: 10 * time.Second}
	defer writer.Close()
	if err = writer.WriteMessages(ctx, kafka.Message{Topic: events.ScanStarted, Key: []byte(scan), Value: raw}); err != nil {
		t.Fatal(err)
	}
	event, err := events.New(events.ScanStarted, "integration-test", scan, "valid", events.ScanRequest{ScanID: scan, RepoURL: "https://github.com/antirez/kilo", CommitSHA: "323d93b29bd89a2cb446de90c4ed4fea1764176e", RequestedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err = bus.Send(ctx, event); err != nil {
		t.Fatal(err)
	}
	consumeCtx, stop := context.WithCancel(ctx)
	finished := make(chan error, 1)
	go func() {
		finished <- bus.Consume(consumeCtx, conn, "event-test-"+uuid.NewString(), []string{events.ScanStarted})
	}()
	deadline = time.Now().Add(20 * time.Second)
	var received, rejected int
	for time.Now().Before(deadline) {
		if err = conn.QueryRow(`SELECT count(*) FROM event_inbox WHERE id=$1`, event.ID).Scan(&received); err != nil {
			stop()
			t.Fatal(err)
		}
		if err = conn.QueryRow(`SELECT count(*) FROM event_rejections`).Scan(&rejected); err != nil {
			stop()
			t.Fatal(err)
		}
		if received == 1 && rejected == 1 {
			break
		}
		select {
		case err := <-finished:
			stop()
			t.Fatalf("consumer stopped: %v", err)
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	select {
	case err := <-finished:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("consumer shutdown timed out")
	}
	if received != 1 || rejected != 1 {
		t.Fatalf("expected one valid and one durably rejected record; received=%d rejected=%d", received, rejected)
	}
}
