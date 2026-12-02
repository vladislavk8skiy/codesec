"""Persistent inbox/outbox owned exclusively by the inference service."""
from __future__ import annotations

import contextlib
import json
import threading
import uuid
from dataclasses import dataclass

import psycopg
from psycopg.types.json import Jsonb

from llm_triage import MAX_REASONING

SCHEMA = """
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
CREATE TABLE IF NOT EXISTS ml_job_models (
 event_id UUID PRIMARY KEY REFERENCES event_inbox(id), version JSONB NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS llm_scores (
 cache_key TEXT PRIMARY KEY, repo_url TEXT NOT NULL, fingerprint TEXT NOT NULL,
 model TEXT NOT NULL, prompt_version TEXT NOT NULL, score DOUBLE PRECISION,
 verdict TEXT NOT NULL, confidence INT, guard_line TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS llm_scores_project ON llm_scores(repo_url,model,prompt_version,fingerprint,created_at);
-- Обоснование ответа языковой модели (с 26.11.2026); у прежних записей NULL.
ALTER TABLE llm_scores ADD COLUMN IF NOT EXISTS reasoning TEXT;
CREATE TABLE IF NOT EXISTS ml_scans (
 repo_url TEXT NOT NULL, scan_id TEXT NOT NULL, seq BIGSERIAL, epoch INT NOT NULL,
 survival DOUBLE PRECISION, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY(repo_url,scan_id)
);
CREATE TABLE IF NOT EXISTS ml_seen (
 repo_url TEXT NOT NULL, fingerprint TEXT NOT NULL, last_seq BIGINT NOT NULL, epoch INT NOT NULL,
 PRIMARY KEY(repo_url,fingerprint)
);
CREATE INDEX IF NOT EXISTS ml_seen_epoch ON ml_seen(repo_url,epoch);
CREATE TABLE IF NOT EXISTS ml_rejected_messages (
 topic TEXT NOT NULL, partition_id INT NOT NULL, message_offset BIGINT NOT NULL,
 payload BYTEA NOT NULL, error TEXT NOT NULL, received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(topic,partition_id,message_offset)
);
"""


@dataclass(frozen=True)
class Job:
    id: str
    event: dict
    token: str
    attempts: int


class LeaseLost(RuntimeError):
    pass


class Store:
    def __init__(self, dsn: str):
        self.dsn = dsn
        self.local = threading.local()
        self._connections = []
        self._lock = threading.Lock()

    def connection(self):
        conn = getattr(self.local, "connection", None)
        if conn is None or conn.closed or conn.broken:
            conn = psycopg.connect(self.dsn, autocommit=True, connect_timeout=10)
            self.local.connection = conn
            with self._lock:
                self._connections.append(conn)
        return conn

    def initialize(self):
        self.connection().execute(SCHEMA, prepare=False)

    def close(self):
        with self._lock:
            for conn in self._connections:
                conn.close()
            self._connections.clear()

    # --- кеш оценок языковой модели (ML-003) ---
    def llm_cached(self, key: str) -> dict | None:
        row = self.connection().execute("""SELECT score,verdict,confidence,guard_line,COALESCE(reasoning,'')
            FROM llm_scores WHERE cache_key=%s""", (key,)).fetchone()
        return None if row is None else {"score": row[0], "verdict": row[1], "confidence": row[2],
                                         "guard_line": row[3], "reasoning": row[4]}

    def llm_put(self, key: str, repo_url: str, fingerprint: str, model: str, prompt_version: str,
                score, verdict: str, confidence, guard_line: str, reasoning: str = ""):
        self.connection().execute("""INSERT INTO llm_scores(cache_key,repo_url,fingerprint,model,prompt_version,
            score,verdict,confidence,guard_line,reasoning) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,NULLIF(%s,''))
            ON CONFLICT DO NOTHING""",
            (key, repo_url, fingerprint, model, prompt_version, score, verdict, confidence, guard_line,
             (reasoning or "").replace("\x00", "")[:MAX_REASONING]))

    def llm_project_scores(self, repo_url: str, model: str, prompt_version: str) -> dict[str, float]:
        """Последняя оценка по отпечатку в проекте (для порога тёплого режима)."""
        rows = self.connection().execute("""SELECT DISTINCT ON (fingerprint) fingerprint, score FROM llm_scores
            WHERE repo_url=%s AND model=%s AND prompt_version=%s AND score IS NOT NULL
            ORDER BY fingerprint, created_at DESC""", (repo_url, model, prompt_version)).fetchall()
        return {fp: float(sc) for fp, sc in rows}

    # --- действующие метки: эпохи кода проекта (глава 2, подраздел 2.5) ---
    def observe_scan(self, repo_url: str, scan_id: str, fingerprints: list[str],
                     min_previous: int = 20, survival_threshold: float = 0.3) -> tuple[int, float | None]:
        """Регистрирует отпечатки запуска и возвращает (эпоха, доля сохранившихся).

        Новая эпоха начинается, если из не менее min_previous отпечатков предыдущего
        запуска репозитория в текущем осталось меньше survival_threshold — код в основном
        переписан. Повтор того же запуска эпоху не меняет."""
        conn = self.connection()
        fps = sorted({fp for fp in fingerprints if fp})
        with conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (repo_url,))
            row = conn.execute("SELECT epoch, survival FROM ml_scans WHERE repo_url=%s AND scan_id=%s",
                               (repo_url, scan_id)).fetchone()
            if row is not None:
                return int(row[0]), row[1]
            prev = conn.execute("SELECT seq, epoch FROM ml_scans WHERE repo_url=%s ORDER BY seq DESC LIMIT 1",
                                (repo_url,)).fetchone()
            epoch, survival = 1, None
            if prev is not None:
                epoch = int(prev[1])
                before = {r[0] for r in conn.execute(
                    "SELECT fingerprint FROM ml_seen WHERE repo_url=%s AND last_seq=%s", (repo_url, prev[0]))}
                if len(before) >= min_previous:
                    survival = len(before & set(fps)) / len(before)
                    if survival < survival_threshold:
                        epoch += 1
            seq = conn.execute("""INSERT INTO ml_scans(repo_url,scan_id,epoch,survival) VALUES(%s,%s,%s,%s)
                RETURNING seq""", (repo_url, scan_id, epoch, survival)).fetchone()[0]
            with conn.cursor() as cur:
                cur.executemany("""INSERT INTO ml_seen(repo_url,fingerprint,last_seq,epoch) VALUES(%s,%s,%s,%s)
                    ON CONFLICT(repo_url,fingerprint) DO UPDATE SET last_seq=GREATEST(ml_seen.last_seq,EXCLUDED.last_seq),
                    epoch=GREATEST(ml_seen.epoch,EXCLUDED.epoch)""", [(repo_url, fp, seq, epoch) for fp in fps])
        return epoch, survival

    def epoch_fingerprints(self, repo_url: str, epoch: int) -> set[str]:
        rows = self.connection().execute("SELECT fingerprint FROM ml_seen WHERE repo_url=%s AND epoch=%s",
                                         (repo_url, epoch)).fetchall()
        return {r[0] for r in rows}

    def accept(self, topic: str, event: dict):
        self.connection().execute("""INSERT INTO event_inbox(id,topic,payload)
             VALUES(%s,%s,%s) ON CONFLICT(id) DO NOTHING""",
                                  (event["id"], topic, Jsonb(event)))

    def reject(self, topic: str, partition: int, offset: int, raw: bytes, error: str):
        self.connection().execute("""INSERT INTO ml_rejected_messages
            (topic,partition_id,message_offset,payload,error) VALUES(%s,%s,%s,%s,%s)
            ON CONFLICT DO NOTHING""", (topic, partition, offset, raw, error[:2000]))

    def claim(self) -> Job | None:
        token = str(uuid.uuid4())
        row = self.connection().execute("""WITH next AS (
            SELECT id FROM event_inbox
            WHERE (state='pending' OR (state='processing' AND locked_until<now()))
              AND available_at<=now()
            ORDER BY received_at LIMIT 1 FOR UPDATE SKIP LOCKED)
            UPDATE event_inbox SET state='processing',locked_until=now()+interval '90 seconds',
                lock_token=%s,attempts=attempts+1
            WHERE id=(SELECT id FROM next) RETURNING id,payload,attempts""", (token,)).fetchone()
        return None if row is None else Job(str(row[0]), row[1], token, row[2])

    def renew(self, job: Job) -> bool:
        # A heartbeat owns its short-lived connection; no connection is shared across threads.
        with psycopg.connect(self.dsn, autocommit=True, connect_timeout=10) as conn:
            result = conn.execute("""UPDATE event_inbox SET locked_until=now()+interval '90 seconds'
                WHERE id=%s AND lock_token=%s AND state='processing'""", (job.id, job.token))
            return result.rowcount == 1

    def bound_version(self, job: Job) -> dict | None:
        row = self.connection().execute("SELECT version FROM ml_job_models WHERE event_id=%s",
                                        (job.id,)).fetchone()
        return None if row is None else row[0]

    def bind_version(self, job: Job, version: dict) -> dict:
        conn = self.connection()
        with conn.transaction():
            lease = conn.execute("""SELECT id FROM event_inbox
                WHERE id=%s AND lock_token=%s AND state='processing' FOR UPDATE""",
                                 (job.id, job.token)).fetchone()
            if lease is None:
                raise LeaseLost("model binding lease was lost")
            conn.execute("""INSERT INTO ml_job_models(event_id,version) VALUES(%s,%s)
                ON CONFLICT DO NOTHING""", (job.id, Jsonb(version)))
            return conn.execute("SELECT version FROM ml_job_models WHERE event_id=%s", (job.id,)).fetchone()[0]

    @staticmethod
    def _enqueue(conn, event: dict):
        conn.execute("""INSERT INTO event_outbox(id,topic,event_key,payload)
            VALUES(%s,%s,%s,%s) ON CONFLICT(id) DO NOTHING""",
                     (event["id"], event["type"], event["correlation_id"], Jsonb(event)))

    def complete(self, job: Job, event: dict):
        conn = self.connection()
        with conn.transaction():
            row = conn.execute("""UPDATE event_inbox SET state='done',processed_at=now(),
                locked_until=NULL,error=NULL WHERE id=%s AND lock_token=%s AND state='processing'
                RETURNING id""", (job.id, job.token)).fetchone()
            if row is None:
                raise LeaseLost("completion lease was lost")
            self._enqueue(conn, event)

    def fail(self, job: Job, error: str, *, terminal_event: dict | None = None,
             permanent: bool = False) -> bool:
        terminal = permanent or job.attempts >= 12
        conn = self.connection()
        with conn.transaction():
            row = conn.execute("""UPDATE event_inbox SET state=%s,locked_until=NULL,error=%s,
                available_at=now()+make_interval(secs=>LEAST(60,attempts*2))
                WHERE id=%s AND lock_token=%s AND state='processing' RETURNING id""",
                               ("dead" if terminal else "pending", error[:2000], job.id, job.token)).fetchone()
            if row is None:
                raise LeaseLost("retry lease was lost")
            if terminal and terminal_event is not None:
                self._enqueue(conn, terminal_event)
        return terminal

    def publish_one(self, send) -> bool:
        conn = self.connection()
        with conn.transaction():
            row = conn.execute("""SELECT id,payload FROM event_outbox
                WHERE published_at IS NULL ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED""").fetchone()
            if row is None:
                return False
            send(row[1])
            conn.execute("UPDATE event_outbox SET published_at=now() WHERE id=%s", (row[0],))
        return True

    def health(self) -> dict:
        with psycopg.connect(self.dsn, autocommit=True, connect_timeout=3) as conn:
            pending, dead = conn.execute("""SELECT
                count(*) FILTER(WHERE state IN ('pending','processing')),
                count(*) FILTER(WHERE state='dead') FROM event_inbox""").fetchone()
            outbox = conn.execute("SELECT count(*) FROM event_outbox WHERE published_at IS NULL").fetchone()[0]
            return {"status": "ok", "service": "ml-inference", "pending": pending,
                    "dead": dead, "outbox_pending": outbox}
