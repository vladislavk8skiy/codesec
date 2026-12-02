"""Persistence contracts against a real PostgreSQL, in an isolated temporary schema."""
import hashlib
import os
import uuid

import psycopg
import pytest

from async_store import LeaseLost
from async_worker import REQUEST_TOPIC, result_event

pytestmark = pytest.mark.skipif(not os.environ.get("POSTGRES_TEST_DSN"),
                                reason="real PostgreSQL not configured")


def test_real_postgres_deduplication_lease_fencing_and_atomic_outbox(store, real_bundle):
    blob, metadata = real_bundle
    scan_id, event_id = str(uuid.uuid4()), str(uuid.uuid4())
    event = {"id": event_id, "schema_version": 1, "type": REQUEST_TOPIC,
             "source": "ml-persistence-integration", "correlation_id": scan_id,
             "data": {"scan": {"scan_id": scan_id}, "training_provenance": metadata["dataset"]}}
    store.accept(REQUEST_TOPIC, event)
    store.accept(REQUEST_TOPIC, event)
    first = store.claim()
    assert first.id == event_id and first.attempts == 1
    assert store.claim() is None
    record = {"model": "persistence-integration", "version": 1,
              "metadata": metadata, "artifact": {"sha256": hashlib.sha256(blob).hexdigest()}}
    assert store.bind_version(first, record) == record
    # Expire the real persisted lease; another claimant must fence the old token.
    conn = store.connection()
    conn.execute("UPDATE event_inbox SET locked_until=now()-interval '1 second' WHERE id=%s", (event_id,))
    second = store.claim()
    assert second.id == first.id and second.token != first.token and second.attempts == 2
    assert store.bound_version(second) == record
    assert not store.renew(first)
    with pytest.raises(LeaseLost):
        store.complete(first, result_event(event, {"status": "COMPLETED"}))
    # A genuine PostgreSQL constraint failure in enqueue must roll back completion.
    result = result_event(event, {"status": "COMPLETED", "calibration": metadata["calibration"]})
    invalid = {**result, "id": "not-a-uuid"}
    with pytest.raises(psycopg.errors.InvalidTextRepresentation):
        store.complete(second, invalid)
    assert conn.execute("SELECT state FROM event_inbox WHERE id=%s", (event_id,)).fetchone()[0] == "processing"
    assert conn.execute("SELECT count(*) FROM event_outbox").fetchone()[0] == 0
    store.complete(second, result)
    assert conn.execute("SELECT state FROM event_inbox WHERE id=%s", (event_id,)).fetchone()[0] == "done"
    assert conn.execute("SELECT payload FROM event_outbox").fetchone()[0] == result
    assert store.claim() is None
