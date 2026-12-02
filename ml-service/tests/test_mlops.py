import hashlib
import io
import os
import uuid
from pathlib import Path

import joblib
import pytest

from mlops import RegistryClient, RegistryError, feature_schema, load_version, verify_artifact
from model import TriageModel



def test_bundle_preserves_real_dataset_and_split_provenance(real_bundle, dataset):
    blob, metadata = real_bundle
    assert metadata["dataset"]["sha256"] == dataset.sha256
    assert metadata["feature_schema"] == feature_schema()
    partitions = metadata["evaluation"]["partitions"]
    train, calibration, test = (set(partitions[p]["groups"]) for p in ("train", "calibration", "test"))
    assert not train & calibration and not train & test and not calibration & test
    assert train | calibration | test == set(dataset.frame["group"])
    assert sum(partitions[p]["rows"] for p in partitions) == len(dataset.frame)
    model = joblib.load(io.BytesIO(blob))
    assert isinstance(model, TriageModel)
    assert metadata["calibration"]["model_sha256"] == hashlib.sha256(blob).hexdigest()
    assert metadata["calibration"]["threshold"] == model.threshold
    assert metadata["calibration"]["partition"]["true"] > 0
    assert set(metadata["training"]["source_sha256"]) >= {"publish.py", "features.py", "model.py"}


def test_artifact_integrity_rejects_truncated_real_dataset():
    data = (Path(__file__).resolve().parents[1] / "data" / "juliet-c-clang18-v1.csv").read_bytes()
    ref = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    verify_artifact(data, ref)
    with pytest.raises(ValueError, match="mismatch"):
        verify_artifact(data[:-1], ref)


@pytest.mark.skipif(not os.environ.get("MODEL_REGISTRY_TEST_URL"), reason="real model registry not configured")
def test_independent_registry_publication_and_if_absent_alias(real_bundle):
    client = RegistryClient(os.environ["MODEL_REGISTRY_TEST_URL"], os.environ["REGISTRY_WRITE_TOKEN"])
    name = "integration-" + uuid.uuid4().hex
    blob, metadata = real_bundle
    record = client.publish(name, blob, metadata)
    assert record["version"] == 1
    assert client.download(record) == blob
    with pytest.raises(RegistryError) as missing:
        client.alias(name)
    assert missing.value.status == 404
    client.activate(name, 1, if_absent=True)
    with pytest.raises(RegistryError) as conflict:
        client.activate(name, 1, if_absent=True)
    assert conflict.value.status == 409
    selected = client.alias(name)
    loaded = load_version(client, selected)
    assert loaded.model_version == name + "/1"
    assert loaded.calibration_version == metadata["calibration"]["version"]


@pytest.mark.skipif(not (os.environ.get("MODEL_REGISTRY_TEST_URL") and os.environ.get("POSTGRES_TEST_DSN")),
                    reason="real registry and PostgreSQL not configured")
def test_worker_readiness_and_cached_model_through_real_registry_failure(real_bundle, store, monkeypatch):
    import json
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    from async_worker import InferenceWorker

    base = os.environ["MODEL_REGISTRY_TEST_URL"]
    admin = RegistryClient(base, os.environ["REGISTRY_WRITE_TOKEN"])
    reader = RegistryClient(base, os.environ["REGISTRY_READ_TOKEN"])
    name = "readiness-" + uuid.uuid4().hex
    blob, metadata = real_bundle
    record = admin.publish(name, blob, metadata)
    with pytest.raises(RegistryError) as denied:
        reader.activate(name, record["version"])
    assert denied.value.status in (401, 403)
    with pytest.raises(RegistryError) as denied:
        # Authorization is checked before multipart parsing. An empty body tests
        # access control without racing an early 401 against a large upload.
        reader.request("POST", f"/models/{name}/versions", b"", "application/octet-stream")
    assert denied.value.status in (401, 403)

    monkeypatch.setenv("POSTGRES_DSN", store.dsn)
    worker = InferenceWorker()
    worker.store.close()
    worker.store = store
    worker.registry = reader
    worker.model_name = name
    server = ThreadingHTTPServer(("127.0.0.1", 0), worker.health_handler())
    http = threading.Thread(target=server.serve_forever, daemon=True)
    http.start()
    url = f"http://127.0.0.1:{server.server_port}/healthz"
    try:
        worker.refresh_model()
        with pytest.raises(urllib.error.HTTPError) as unhealthy:
            urllib.request.urlopen(url, timeout=5)
        assert unhealthy.value.code == 503
        assert worker.model_health()["registry_status"] == "missing"
        admin.activate(name, record["version"], if_absent=True)
        worker.refresh_model()
        with urllib.request.urlopen(url, timeout=5) as response:
            health = json.load(response)
        assert health["model_ready"] and health["registry_status"] == "ready"
        assert health["active_model"] == name + "/1"
        # Interrupt the real network connection; no replacement registry is used.
        worker.registry = RegistryClient("http://127.0.0.1:1", reader.token)
        worker.refresh_model()
        with urllib.request.urlopen(url, timeout=5) as response:
            health = json.load(response)
        assert health["serving_cached"] and health["registry_status"] == "unavailable"
        assert worker.cached_version(record).model_version == name + "/1"
        worker.registry = reader
        worker.refresh_model()
        assert worker.model_health()["registry_status"] == "ready"
        assert not worker.model_health()["serving_cached"]
    finally:
        server.shutdown()
        server.server_close()
        http.join(timeout=5)
        worker.producer.flush(1)


class _BlobClient:
    def __init__(self, blob):
        self.blob, self.downloads = blob, 0

    def download(self, record):
        self.downloads += 1
        return self.blob


def test_load_version_trust_allowlist_and_calibration_checks(real_bundle, monkeypatch):
    blob, metadata = real_bundle
    digest = hashlib.sha256(blob).hexdigest()
    record = {"model": "m", "version": 1, "metadata": metadata, "artifact": {"sha256": digest}}

    monkeypatch.setenv("MODEL_TRUSTED_SHA256", "0" * 64)
    client = _BlobClient(blob)
    with pytest.raises(ValueError, match="MODEL_TRUSTED_SHA256"):
        load_version(client, record)
    assert client.downloads == 0  # rejected before the pickle is fetched or loaded

    monkeypatch.setenv("MODEL_TRUSTED_SHA256", "0" * 64 + "," + digest.upper())
    assert load_version(_BlobClient(blob), record).model_version == "m/1"

    monkeypatch.delenv("MODEL_TRUSTED_SHA256")
    broken = dict(metadata, calibration=dict(metadata["calibration"], alpha=1.5))
    client = _BlobClient(blob)
    with pytest.raises(ValueError, match="alpha"):
        load_version(client, dict(record, metadata=broken))
    assert client.downloads == 0
