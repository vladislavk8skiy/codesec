"""BatchScore через настоящий gRPC-сервер на модели, обученной на реальном наборе."""
import importlib
from concurrent import futures

import grpc
import pytest

from gen import ml_scoring_pb2 as pb2
from gen import ml_scoring_pb2_grpc as pb2_grpc


@pytest.fixture()
def client(tmp_path, monkeypatch, small_model, dataset):
    monkeypatch.setenv("MODELS_DIR", str(tmp_path))
    import registry
    importlib.reload(registry)
    model, _ = small_model
    registry.register_version("test", model, dataset={"version": dataset.version}, metrics={})
    import server
    importlib.reload(server)
    srv = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    pb2_grpc.add_MLScoringServiceServicer_to_server(server.MLScoringServicer(), srv)
    port = srv.add_insecure_port("127.0.0.1:0")
    srv.start()
    yield pb2_grpc.MLScoringServiceStub(grpc.insecure_channel(f"127.0.0.1:{port}"))
    srv.stop(None)


def test_health(client, dataset):
    h = client.HealthCheck(pb2.HealthCheckRequest())
    assert h.ok and h.status == "SERVING" and h.dataset_version == dataset.version


def test_batch_score(client, dataset):
    row = dataset.frame.iloc[0]
    req = pb2.BatchScoreRequest(scan_id="s", features=[
        pb2.FindingFeatures(finding_id="a", analyzer=row["analyzer"], rule_id=row["rule"],
                            message=row["message"], language="C",
                            flow_length=int(row["flow_length"]), flow_lines=int(row["flow_lines"]),
                            code_line=row["code"], flow_code=row["flow_code"]),
        pb2.FindingFeatures(finding_id="b", analyzer="Semgrep OSS", rule_id="x", language="C"),
        pb2.FindingFeatures(finding_id="c", analyzer="clang", rule_id="security.insecureAPI.strcpy", language="C"),
    ])
    r = client.BatchScore(req)
    assert r.model_version == "test" and 0 <= r.threshold <= 1 and abs(r.target_recall - 0.95) < 1e-9
    a, b, c = r.scores
    assert a.finding_id == "a" and a.scored and 0 <= a.p_true_positive <= 1
    assert a.suggested_label in ("true_positive", "false_positive")
    assert b.finding_id == "b" and not b.scored  # semgrep нет в обучающем наборе
    assert c.finding_id == "c" and not c.scored  # этой проверки нет в наборе
