// Package durable provides service-local inbox/outbox persistence.
package durable

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"codesec-monitor/internal/events"

	"github.com/google/uuid"
)

const Schema = `
CREATE TABLE IF NOT EXISTS event_inbox (
 id UUID PRIMARY KEY, topic TEXT NOT NULL, payload JSONB NOT NULL,
 state TEXT NOT NULL DEFAULT 'pending', attempts INT NOT NULL DEFAULT 0,
 available_at TIMESTAMPTZ NOT NULL DEFAULT now(), locked_until TIMESTAMPTZ, lock_token UUID,
 error TEXT, received_at TIMESTAMPTZ NOT NULL DEFAULT now(), processed_at TIMESTAMPTZ
);
-- Переименование столбцов захвата в базах, созданных до 25.11.2026.
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema()
            AND table_name='event_inbox' AND column_name='lease_until') THEN
  ALTER TABLE event_inbox RENAME COLUMN lease_until TO locked_until;
 END IF;
 IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema()
            AND table_name='event_inbox' AND column_name='lease_token') THEN
  ALTER TABLE event_inbox RENAME COLUMN lease_token TO lock_token;
 END IF;
END $$;
CREATE INDEX IF NOT EXISTS inbox_pending ON event_inbox(state,available_at);
CREATE TABLE IF NOT EXISTS event_outbox (
 id UUID PRIMARY KEY, topic TEXT NOT NULL, event_key TEXT NOT NULL, payload JSONB NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), published_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS outbox_pending ON event_outbox(created_at) WHERE published_at IS NULL;
CREATE TABLE IF NOT EXISTS event_rejections (
 topic TEXT NOT NULL, partition_id INT NOT NULL, offset_id BIGINT NOT NULL,
 payload BYTEA NOT NULL, error TEXT NOT NULL, received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(topic,partition_id,offset_id)
);
`

type Executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// Permanent marks malformed or contradictory business data, rather than an outage.
// Such events remain visible in the local inbox as dead records.
type Permanent struct{ Err error }

func (e Permanent) Error() string { return e.Err.Error() }
func (e Permanent) Unwrap() error { return e.Err }
func Reject(err error) error      { return Permanent{Err: err} }

// Waiting marks an event whose dependency (for example, a projection built from
// another topic) has not arrived yet. Such retries do not consume attempts;
// the event becomes dead only if the dependency is missing for WaitLimit.
type Waiting struct{ Err error }

func (e Waiting) Error() string { return e.Err.Error() }
func (e Waiting) Unwrap() error { return e.Err }
func Wait(err error) error      { return Waiting{Err: err} }

// WaitLimit bounds how long an event may wait for its dependency.
const WaitLimit = 24 * time.Hour

func Enqueue(ctx context.Context, q Executor, e events.Event) error {
	if err := e.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(raw) > 1<<20 {
		return fmt.Errorf("event exceeds 1 MiB; use an artifact reference")
	}
	_, err = q.ExecContext(ctx, `INSERT INTO event_outbox(id,topic,event_key,payload) VALUES($1,$2,$3,$4) ON CONFLICT(id) DO NOTHING`, e.ID, e.Type, e.CorrelationID, string(raw))
	return err
}

func Accept(ctx context.Context, conn *sql.DB, topic string, e events.Event) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if topic != e.Type {
		return fmt.Errorf("topic/envelope mismatch")
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO event_inbox(id,topic,payload) VALUES($1,$2,$3) ON CONFLICT(id) DO NOTHING`, e.ID, topic, string(raw))
	return err
}

// RejectRecord durably quarantines an invalid broker record before its offset is committed.
func RejectRecord(ctx context.Context, conn *sql.DB, topic string, partition int, offset int64, payload []byte, cause error) error {
	_, err := conn.ExecContext(ctx, `INSERT INTO event_rejections(topic,partition_id,offset_id,payload,error) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, topic, partition, offset, payload, cause.Error())
	return err
}

func Transaction(ctx context.Context, conn *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func Process(ctx context.Context, conn *sql.DB, handler func(context.Context, events.Event) error) {
	for ctx.Err() == nil {
		token := uuid.NewString()
		var id string
		var raw []byte
		err := conn.QueryRowContext(ctx, `WITH next AS (
   SELECT id FROM event_inbox WHERE (state='pending' OR (state='processing' AND locked_until<now()))
   AND available_at<=now() ORDER BY received_at,id LIMIT 1 FOR UPDATE SKIP LOCKED)
   UPDATE event_inbox SET state='processing',locked_until=now()+interval '90 seconds',lock_token=$1,attempts=attempts+1
   WHERE id=(SELECT id FROM next) RETURNING id,payload`, token).Scan(&id, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			pause(ctx, 250*time.Millisecond)
			continue
		}
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("inbox claim: %v", err)
			}
			pause(ctx, time.Second)
			continue
		}
		jobCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go renew(jobCtx, conn, id, token, cancel, done)
		var event events.Event
		err = json.Unmarshal(raw, &event)
		if err != nil {
			err = Reject(err)
		} else if invalid := event.Validate(); invalid != nil {
			err = Reject(invalid)
		} else {
			err = handler(jobCtx, event)
		}
		cancel()
		<-done
		// Shutdown releases ownership without consuming a retry for an interrupted job.
		finishCtx, finishCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if ctx.Err() != nil {
			_, err = conn.ExecContext(finishCtx, `UPDATE event_inbox SET state='pending',available_at=now(),locked_until=NULL,lock_token=NULL,attempts=GREATEST(0,attempts-1) WHERE id=$1 AND lock_token=$2 AND state='processing'`, id, token)
		} else if err == nil {
			_, err = conn.ExecContext(finishCtx, `UPDATE event_inbox SET state='done',processed_at=now(),locked_until=NULL,lock_token=NULL,error=NULL WHERE id=$1 AND lock_token=$2 AND state='processing'`, id, token)
		} else {
			var waiting Waiting
			if errors.As(err, &waiting) {
				_, err = conn.ExecContext(finishCtx, `UPDATE event_inbox SET state=CASE WHEN received_at<now()-make_interval(secs=>$4) THEN 'dead' ELSE 'pending' END,
    available_at=now()+interval '15 seconds',locked_until=NULL,lock_token=NULL,attempts=GREATEST(0,attempts-1),error=$3
    WHERE id=$1 AND lock_token=$2 AND state='processing'`, id, token, err.Error(), WaitLimit.Seconds())
				finishCancel()
				if err != nil {
					log.Printf("inbox finish %s: %v", id, err)
				}
				continue
			}
			log.Printf("inbox %s %s: %v", event.Type, id, err)
			var permanent Permanent
			isPermanent := errors.As(err, &permanent)
			_, err = conn.ExecContext(finishCtx, `UPDATE event_inbox SET state=CASE WHEN $4 OR attempts>=12 THEN 'dead' ELSE 'pending' END,
    available_at=now()+make_interval(secs=>LEAST(60,attempts*2)),locked_until=NULL,lock_token=NULL,error=$3
    WHERE id=$1 AND lock_token=$2 AND state='processing'`, id, token, err.Error(), isPermanent)
		}
		finishCancel()
		if err != nil {
			log.Printf("inbox finish %s: %v", id, err)
		}
	}
}

func renew(ctx context.Context, conn *sql.DB, id, token string, cancel context.CancelFunc, done chan<- struct{}) {
	defer close(done)
	tick := time.NewTicker(25 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			heartbeatCtx, stop := context.WithTimeout(ctx, 10*time.Second)
			result, err := conn.ExecContext(heartbeatCtx, `UPDATE event_inbox SET locked_until=now()+interval '90 seconds' WHERE id=$1 AND lock_token=$2 AND state='processing'`, id, token)
			stop()
			if err != nil {
				cancel()
				return
			}
			n, err := result.RowsAffected()
			if err != nil || n != 1 {
				cancel()
				return
			}
		}
	}
}

func Publish(ctx context.Context, conn *sql.DB, send func(context.Context, events.Event) error) {
	for ctx.Err() == nil {
		err := Transaction(ctx, conn, func(tx *sql.Tx) error {
			var id string
			var raw []byte
			if err := tx.QueryRowContext(ctx, `SELECT id,payload FROM event_outbox WHERE published_at IS NULL ORDER BY created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&id, &raw); err != nil {
				return err
			}
			var event events.Event
			if err := json.Unmarshal(raw, &event); err != nil {
				return err
			}
			sendCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			if err := send(sendCtx, event); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE event_outbox SET published_at=now() WHERE id=$1`, id)
			return err
		})
		if errors.Is(err, sql.ErrNoRows) {
			pause(ctx, 200*time.Millisecond)
		} else if err != nil {
			if ctx.Err() == nil {
				log.Printf("outbox: %v", err)
			}
			pause(ctx, time.Second)
		}
	}
}
func pause(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
