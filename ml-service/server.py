"""gRPC-сервер ML-сервиса: оценка предупреждений и предложение разметки.

Контракт — orchestrator/proto/ml_scoring.proto. Модель — активная версия из
реестра (registry.py), обученная train.py на размеченном наборе.
"""
from __future__ import annotations

import logging
import os
import time
from concurrent import futures

import grpc

import registry
from features import frame_from_requests
from gen import ml_scoring_pb2 as pb2
from gen import ml_scoring_pb2_grpc as pb2_grpc

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("ml-service")


class MLScoringServicer(pb2_grpc.MLScoringServiceServicer):
    def __init__(self):
        self._loaded = None
        self._load_error = None
        try:
            self._loaded = registry.load_model()
            log.info("модель %s (набор %s) загружена, порог %.4f",
                     self._loaded.version, self._loaded.dataset.get("version"),
                     self._loaded.model.threshold)
        except Exception as exc:  # noqa: BLE001 — сервис отвечает MODEL_NOT_LOADED
            self._load_error = str(exc)
            log.error("модель не загружена: %s", exc)

    def BatchScore(self, request, context):
        if self._loaded is None:
            context.abort(grpc.StatusCode.UNAVAILABLE, f"модель не загружена: {self._load_error}")
        model = self._loaded.model
        t0 = time.monotonic()

        feats = list(request.features)
        idx = [i for i, f in enumerate(feats) if model.applicable(f.analyzer, f.rule_id, f.language)]
        probs = model.predict_proba(frame_from_requests(feats[i] for i in idx))
        by_index = dict(zip(idx, probs))

        scores = []
        for i, f in enumerate(feats):
            if i in by_index:
                p = float(by_index[i])
                scores.append(pb2.FindingScore(finding_id=f.finding_id, scored=True,
                                               p_true_positive=p, suggested_label=model.suggest(p)))
            else:
                scores.append(pb2.FindingScore(finding_id=f.finding_id, scored=False))

        log.info("BatchScore scan=%s: предупреждений %d, оценено %d, %.0f мс",
                 request.scan_id, len(feats), len(idx), (time.monotonic() - t0) * 1000)
        return pb2.BatchScoreResponse(scan_id=request.scan_id, scores=scores,
                                      model_version=self._loaded.version,
                                      threshold=model.threshold,
                                      target_recall=1.0 - model.alpha)

    def HealthCheck(self, request, context):
        if self._loaded is None:
            return pb2.HealthCheckResponse(ok=False, status="MODEL_NOT_LOADED")
        return pb2.HealthCheckResponse(ok=True, status="SERVING",
                                       model_version=self._loaded.version,
                                       dataset_version=self._loaded.dataset.get("version", ""))


def serve():
    port = os.environ.get("ML_SERVICE_PORT", "50051")
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=int(os.environ.get("ML_SERVICE_WORKERS", "4"))))
    pb2_grpc.add_MLScoringServiceServicer_to_server(MLScoringServicer(), server)
    server.add_insecure_port(f"[::]:{port}")
    log.info("ML-сервис слушает порт %s", port)
    server.start()
    server.wait_for_termination()


if __name__ == "__main__":
    serve()
