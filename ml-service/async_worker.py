"""Asynchronous ML inference with a service-owned database and model registry."""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import signal
import threading
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from confluent_kafka import Consumer, KafkaError, KafkaException, Producer

from concurrent.futures import ThreadPoolExecutor

from async_store import Job, LeaseLost, Store
from llm_triage import PROMPT_VERSION, LLMClient, LLMConfig, build_prompt, cache_key, guard_supported
from triage_mode import (ModeConfig, ModeDecision, decide, effective_labels, label_analyzers, project_labels,
                         repo_key)
from features import frame_from_requests
from mlops import LoadedVersion, ObjectStore, RegistryClient, RegistryError, canonical_json, finding_features, load_version

log = logging.getLogger("ml-inference")
REQUEST_TOPIC = "ml.score.requested"
RESULT_TOPIC = "ml.score.completed"


class InvalidJob(ValueError):
    pass


def reject_json_constant(value: str):
    raise ValueError("non-finite JSON constant: " + value)


def now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_envelope(event: dict, topic: str) -> None:
    if not isinstance(event, dict):
        raise ValueError("event envelope must be an object")
    if not all(isinstance(event.get(key), str) for key in ("id", "source", "correlation_id", "occurred_at")):
        raise ValueError("event identifiers and timestamp must be strings")
    uuid.UUID(event["id"])
    if (type(event.get("schema_version")) is not int or event["schema_version"] != 1 or event.get("type") != topic or topic != REQUEST_TOPIC or
            not event.get("source") or not isinstance(event.get("data"), dict)):
        raise ValueError("unsupported event envelope")
    uuid.UUID(event["correlation_id"])
    at = datetime.fromisoformat(event["occurred_at"].replace("Z", "+00:00"))
    if at.tzinfo is None:
        raise ValueError("event timestamp must include a timezone")


def result_event(source: dict, data: dict) -> dict:
    correlation = source["correlation_id"]
    key = f"{RESULT_TOPIC}:{correlation}:{source['id']}"
    return {"id": str(uuid.uuid5(uuid.NAMESPACE_OID, key)), "schema_version": 1,
            "type": RESULT_TOPIC, "source": "ml-inference", "correlation_id": correlation,
            "occurred_at": now(), "data": data}


def score_findings(loaded: LoadedVersion, findings: list[dict], scan_id: str) -> list[dict]:
    if not isinstance(findings, list):
        raise InvalidJob("normalized findings must be a list")
    features = []
    selected = []
    ids = set()
    scores = []
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict) or finding.get("ScanID") != scan_id:
            raise InvalidJob("finding does not belong to the requested scan")
        finding_id = str(uuid.UUID(finding["ID"]))
        if finding_id in ids:
            raise InvalidJob("duplicate finding ID")
        ids.add(finding_id)
        scores.append({"finding_id": finding_id, "scored": False, "p_true": 0.0, "suggestion": ""})
        feature = finding_features(finding)
        if finding.get("Type") == "SAST" and loaded.model.applicable(
                feature["analyzer"], feature["rule_id"], feature["language"]):
            features.append(feature)
            selected.append(index)
    if features:
        probabilities = loaded.model.predict_proba(frame_from_requests(features))
        for index, probability in zip(selected, probabilities, strict=True):
            p = float(probability)
            if not math.isfinite(p) or not 0 <= p <= 1:
                raise ValueError("model returned an invalid score")
            scores[index].update(scored=True, p_true=p, suggestion=loaded.model.suggest(p))
    return scores


# языки, которые оценивает языковая модель (LLM_LANGUAGES); перенесённый порог — только cold_languages
LLM_LANGUAGES = {x.strip() for x in os.environ.get("LLM_LANGUAGES", "C,C++,Go,Java,Python,JavaScript,TypeScript,C#,Kotlin,Rust,PHP,Ruby").split(",") if x.strip()}
CATBOOST_SCORE_VERSION = "catboost-warning-context"
HOT_SCORE_VERSION = "project-model-warning-context"


def _check_findings(findings: list, scan_id: str) -> None:
    if not isinstance(findings, list):
        raise InvalidJob("normalized findings must be a list")
    ids = set()
    for finding in findings:
        if not isinstance(finding, dict) or finding.get("ScanID") != scan_id:
            raise InvalidJob("finding does not belong to the requested scan")
        finding_id = str(uuid.UUID(finding["ID"]))
        if finding_id in ids:
            raise InvalidJob("duplicate finding ID")
        ids.add(finding_id)


def llm_explanation(verdict: str, confidence, guard_line: str, reasoning: str) -> dict:
    """Ответ языковой модели для карточки эксперта (поля llm_* артефакта ml-scores).

    Добавляется только к предупреждениям, оценку которых дала языковая модель. Текст —
    недоверенный ответ внешней модели: он не логируется и показывается с экранированием."""
    out = {"llm_verdict": verdict}
    try:
        out["llm_confidence"] = max(1, min(5, int(confidence)))   # та же шкала, что в score()
    except (TypeError, ValueError):
        pass
    if guard_line:
        out["llm_guard_line"] = guard_line
    if reasoning:
        out["llm_reasoning"] = reasoning
    return out


def _store_scores(store, repo: str, model: str, version: str, items: list[tuple[str, str, float]]):
    for key, fp, p in items:
        store.llm_put(key, repo, fp, model, version, p, "", None, "")


def score_findings_auto(findings: list[dict], scan: dict, catboost: LoadedVersion | None,
                        client: LLMClient | None, store, labels: dict[str, str], cfg: ModeConfig,
                        hot: LoadedVersion | None = None, workers: int = 4,
                        analyzers: dict[str, str] | None = None,
                        version_base: str = "") -> tuple[list[dict], ModeDecision]:
    """Оценка с автоматическим выбором режима (triage_mode.py); языковая модель необязательна."""
    _check_findings(findings, scan["scan_id"])
    repo = scan.get("repo_url", "")
    epoch, survival = store.observe_scan(repo, scan["scan_id"], [f.get("Fingerprint", "") for f in findings],
                                         cfg.rewrite_min_previous, cfg.rewrite_survival)
    labels = effective_labels(labels, epoch, store.epoch_fingerprints(repo, epoch) if epoch > 1 else None)

    def own_labels(name: str) -> dict[str, str]:
        # без сведений об анализаторах (analyzers=None) — режим по проекту в целом
        return labels if analyzers is None else {fp: v for fp, v in labels.items() if analyzers.get(fp) == name}

    def population(name: str | None) -> list[str]:
        # калибровочная совокупность пары: предупреждения анализатора в текущем запуске и
        # отпечатки с действующими решениями (в том числе исправленные к этому запуску);
        # предупреждения, исчезнувшие до разметки, не считаются пропусками
        current = [f.get("Fingerprint", "") for f in findings if name is None or f.get("Analyzer", "") == name]
        return current + list(own_labels(name) if name is not None else labels)

    # горячий режим определяется для пары «проект — анализатор» (A-05): модель проекта
    # применяется к предупреждениям тех анализаторов, для которых выполнены его условия
    hot_pairs: dict[str, ModeDecision] = {}
    hot_scores: list[dict] | None = None
    if hot is not None:
        # оценки модели проекта сохраняются по отпечатку: по ним, как в тёплом режиме,
        # рассчитывается конформный порог на истинных калибровочного префикса пары
        hot_scores = score_findings(hot, findings, scan["scan_id"])
        _store_scores(store, repo, hot.model_version, HOT_SCORE_VERSION,
                      [(hashlib.sha256((hot.model_version + "\x00" + canonical_json(finding_features(f)).decode())
                                       .encode()).hexdigest(), f.get("Fingerprint", ""), sc["p_true"])
                       for f, sc in zip(findings, hot_scores, strict=True) if sc["scored"]])
        hot_project = store.llm_project_scores(repo, hot.model_version, HOT_SCORE_VERSION)
        for name in sorted({f.get("Analyzer", "") for f in findings}):
            d = decide(repo, own_labels(name), None, {}, True, cfg, population(name), hot_project)
            if d.mode == "hot":
                d.epoch, d.survival = epoch, survival
                hot_pairs[name] = d
    scores = [{"finding_id": str(uuid.UUID(f["ID"])), "scored": False, "p_true": 0.0, "suggestion": ""}
              for f in findings]
    # CatBoost (CPU): применимые предупреждения
    p_cb: dict[int, float] = {}
    if catboost is not None:
        sel, feats = [], []
        for index, f in enumerate(findings):
            feature = finding_features(f)
            if f.get("Type") == "SAST" and catboost.model.applicable(
                    feature["analyzer"], feature["rule_id"], feature["language"]):
                sel.append(index)
                feats.append(feature)
        if feats:
            probs = catboost.model.predict_proba(frame_from_requests(feats))
            items = []
            for index, feature, prob in zip(sel, feats, probs, strict=True):
                p = float(prob)
                if not math.isfinite(p) or not 0 <= p <= 1:
                    raise ValueError("model returned an invalid score")
                p_cb[index] = p
                items.append((hashlib.sha256((catboost.model_version + "\x00" + canonical_json(feature).decode())
                                              .encode()).hexdigest(), findings[index].get("Fingerprint", ""), p))
            _store_scores(store, repo, catboost.model_version, CATBOOST_SCORE_VERSION, items)
    # языковая модель (GPU, необязательно): SAST на C/C++
    p_llm: dict[int, float] = {}
    llm_info: dict[int, dict] = {}
    if client is not None:
        todo = []
        for index, f in enumerate(findings):
            if f.get("Type") == "SAST" and f.get("Language") in LLM_LANGUAGES:
                prompt = build_prompt(f)
                if prompt is not None:
                    todo.append((index, f, prompt))

        def one(item):
            index, f, prompt = item
            lang = f.get("Language", "C")
            key = cache_key(client.cfg.model, prompt, lang)
            cached = store.llm_cached(key)
            if cached is None:
                try:
                    v = client.ask(prompt, lang)
                except Exception as exc:   # ошибка по одному предупреждению не срывает запуск (A-07)
                    log.warning("LLM error for finding %s: %s", f.get("ID"), exc)
                    return index, None, None
                p = v.score if guard_supported(prompt, v.guard_line) else None
                store.llm_put(key, repo, f.get("Fingerprint", ""), client.cfg.model, PROMPT_VERSION,
                              p, v.verdict, v.confidence, v.guard_line, v.reasoning)
                return index, p, llm_explanation(v.verdict, v.confidence, v.guard_line, v.reasoning)
            # у записей кеша до 26.11.2026 обоснования нет — блок в карточке не показывается
            return index, cached["score"], llm_explanation(cached.get("verdict") or "", cached.get("confidence"),
                                                           cached.get("guard_line") or "",
                                                           cached.get("reasoning") or "")

        with ThreadPoolExecutor(max(1, workers)) as pool:
            for index, p, info in pool.map(one, todo):
                if p is not None and math.isfinite(p) and 0 <= p <= 1:
                    p_llm[index] = float(p)      # неразборчивый ответ: без оценки
                    llm_info[index] = info
    llm_project = store.llm_project_scores(repo, client.cfg.model, PROMPT_VERSION) if client else None
    cb_project = store.llm_project_scores(repo, catboost.model_version, CATBOOST_SCORE_VERSION) if catboost else {}
    decision = decide(repo, labels, llm_project, cb_project, False, cfg, population(None))
    decision.epoch, decision.survival = epoch, survival
    # режим для пары «проект — анализатор»: калибруют только решения по тому же анализатору,
    # и только размеченный без пропусков префикс калибровочной выборки в порядке u (A-02)
    per: dict[str, ModeDecision] = dict(hot_pairs)
    for name in sorted({f.get("Analyzer", "") for i, f in enumerate(findings) if i in p_cb or i in p_llm}):
        if name in per:
            continue
        per[name] = decide(repo, own_labels(name), llm_project, cb_project, False, cfg, population(name))
        per[name].epoch, per[name].survival = epoch, survival
    decision.per_analyzer = per
    if hot_scores is not None:
        for index, f in enumerate(findings):
            if f.get("Analyzer", "") in hot_pairs and hot_scores[index]["scored"]:
                scores[index] = dict(hot_scores[index])
                # подсказка — по конформному порогу пары, а не по порогу из пакета модели
                scores[index]["suggestion"] = hot_pairs[f.get("Analyzer", "")].suggestion(
                    None, hot_scores[index]["p_true"])
                if version_base:
                    scores[index]["model_version"] = f"{version_base}/hot"
    for index in set(p_cb) | set(p_llm):
        if findings[index].get("Analyzer", "") in hot_pairs:
            continue
        pl, pc = p_llm.get(index), p_cb.get(index)
        d = per.get(findings[index].get("Analyzer", ""), decision)
        sug = d.suggestion(pl, pc)
        if d.mode == "cold" and findings[index].get("Language") not in cfg.cold_languages:
            sug = ""     # перенесённый порог не измерен для этого языка: оценка только для сортировки
        scores[index].update(scored=True, p_true=pl if pl is not None else pc, suggestion=sug)
        if version_base:
            scores[index]["model_version"] = f"{version_base}/{d.mode}"
        if pl is not None:
            scores[index]["p_llm"] = pl
            scores[index].update(llm_info[index])   # ответ модели, давшей оценку p_true
        if pc is not None:
            scores[index]["p_catboost"] = pc
    return scores, decision


class InferenceWorker:
    def __init__(self):
        self.store = Store(os.environ["POSTGRES_DSN"])
        self.registry = RegistryClient()
        self.objects = ObjectStore()
        self.stop = threading.Event()
        self.loaded: OrderedDict[tuple[str, int], LoadedVersion] = OrderedDict()
        self.model_lock = threading.RLock()
        self.active_record = None
        self.registry_status = "starting"
        self.registry_checked_at = None
        self.threads = []
        self.last_error = ""
        self.model_name = os.environ.get("MODEL_NAME", "warning-triage")
        self.model_alias = os.environ.get("MODEL_ALIAS", "production")
        llm_cfg = LLMConfig.from_env()
        self.triage_mode = os.environ.get("TRIAGE_MODE", "auto")   # auto | legacy
        self.llm = LLMClient(llm_cfg) if llm_cfg else None
        self.mode_cfg = ModeConfig.from_env()
        self.llm_workers = int(os.environ.get("LLM_CONCURRENCY", "4"))
        self.brokers = os.environ.get("KAFKA_BROKERS", "kafka:9092")
        self.producer = Producer({"bootstrap.servers": self.brokers, "enable.idempotence": True,
                                  "acks": "all", "delivery.timeout.ms": 30000,
                                  "client.id": "codesec-ml-inference"})

    def run(self):
        self.store.initialize()
        for name, target in (("model-refresh", self.refresh_models), ("consume", self.consume),
                             ("process", self.process), ("publish", self.publish)):
            thread = threading.Thread(name=name, target=target, daemon=True)
            thread.start()
            self.threads.append(thread)
        host, _, port = os.environ.get("HTTP_ADDR", ":8080").rpartition(":")
        server = ThreadingHTTPServer((host or "0.0.0.0", int(port)), self.health_handler())
        http_thread = threading.Thread(target=server.serve_forever, daemon=True)
        http_thread.start()
        try:
            self.stop.wait()
        finally:
            server.shutdown()
            server.server_close()
            for thread in self.threads:
                thread.join(timeout=65)
            self.producer.flush(5)
            self.store.close()

    def health_handler(self):
        worker = self

        class Health(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/healthz":
                    self.send_error(404)
                    return
                try:
                    body = worker.store.health()
                    body["workers_alive"] = all(t.is_alive() for t in worker.threads)
                    model_health = worker.model_health()
                    body.update(model_health)
                    ready = body["workers_alive"] and model_health["model_ready"]
                    body["status"] = "ok" if ready else "unavailable"
                    status = 200 if ready else 503
                except Exception:
                    body, status = {"status": "unavailable", "service": "ml-inference"}, 503
                payload = canonical_json(body)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args):
                pass

        return Health

    def consume(self):
        while not self.stop.is_set():
            consumer = Consumer({"bootstrap.servers": self.brokers,
                                 "group.id": os.environ.get("KAFKA_GROUP_ID", "codesec-ml-inference"),
                                 "enable.auto.commit": False, "enable.auto.offset.store": False,
                                 "auto.offset.reset": "earliest", "isolation.level": "read_committed"})
            try:
                consumer.subscribe([REQUEST_TOPIC])
                while not self.stop.is_set():
                    message = consumer.poll(1)
                    if message is None:
                        continue
                    if message.error():
                        if message.error().code() == KafkaError._PARTITION_EOF:
                            continue
                        raise KafkaException(message.error())
                    raw = message.value() or b""
                    try:
                        if len(raw) > 2 * 1024 * 1024:
                            raise ValueError("event exceeds size limit")
                        event = json.loads(raw, parse_constant=reject_json_constant)
                        validate_envelope(event, message.topic())
                    except (ValueError, KeyError, TypeError) as exc:
                        self.store.reject(message.topic(), message.partition(), message.offset(), raw, str(exc))
                        log.error("rejected Kafka message %s/%s/%s: %s", message.topic(), message.partition(), message.offset(), exc)
                    else:
                        self.store.accept(message.topic(), event)
                    # Both accepted messages and invalid envelopes are durable before acknowledgment.
                    consumer.commit(message=message, asynchronous=False)
            except Exception as exc:
                self.record_error("consumer", exc)
                self.stop.wait(2)
            finally:
                consumer.close()

    def cached_version(self, record: dict) -> LoadedVersion:
        key = (record["model"], int(record["version"]))
        with self.model_lock:
            cached = self.loaded.get(key)
            if cached is not None:
                self.loaded.move_to_end(key)
                return cached
        # Do not block health responses while downloading/verifying a new artifact.
        loaded = load_version(self.registry, record)
        with self.model_lock:
            self.loaded[key] = loaded
            while len(self.loaded) > 2:
                self.loaded.popitem(last=False)
        log.info("loaded model %s calibration=%s", loaded.model_version, loaded.calibration_version)
        return loaded

    def model_health(self) -> dict:
        with self.model_lock:
            serving = self.active_record is not None and self.registry_status in ("ready", "unavailable")
            return {"model_ready": serving, "registry_status": self.registry_status,
                    "registry_checked_at": self.registry_checked_at,
                    "serving_cached": serving and self.registry_status == "unavailable",
                    "active_model": (f"{self.active_record['model']}/{self.active_record['version']}"
                                     if self.active_record else None),
                    "loaded_models": [f"{m}/{v}" for m, v in self.loaded]}

    def refresh_model(self):
        try:
            record = self.registry.alias(self.model_name, self.model_alias)
            self.cached_version(record)
            with self.model_lock:
                self.active_record = record
                self.registry_status = "ready"
                self.registry_checked_at = now()
        except Exception as exc:
            if isinstance(exc, RegistryError) and exc.status < 500:
                state = "missing" if exc.status == 404 else "rejected"
            elif isinstance(exc, (ValueError, KeyError, TypeError)):
                state = "invalid"
            else:
                state = "unavailable"
            with self.model_lock:
                self.registry_status = state
                self.registry_checked_at = now()
            self.record_error("model refresh", exc)

    def refresh_models(self):
        while not self.stop.is_set():
            self.refresh_model()
            self.stop.wait(10)

    def load_for_job(self, job: Job) -> LoadedVersion:
        record = self.store.bound_version(job)
        if record is None:
            with self.model_lock:
                if self.active_record is None or self.registry_status not in ("ready", "unavailable"):
                    raise RuntimeError("production model is not available: " + self.registry_status)
                selected = self.active_record
            record = self.store.bind_version(job, selected)
        return self.cached_version(record)

    def process_job(self, job: Job) -> dict:
        request = job.event["data"]
        scan = request.get("scan")
        if not isinstance(scan, dict) or scan.get("scan_id") != job.event["correlation_id"]:
            raise InvalidJob("request scan/correlation mismatch")
        ref = request.get("findings", {})
        if ref.get("kind") != "normalized-findings" or ref.get("bucket") != "analyzer-results":
            raise InvalidJob("scoring requires a normalized findings artifact")
        findings = json.loads(self.objects.get(ref), parse_constant=reject_json_constant)
        if findings is None:
            findings = []
        if self.triage_mode == "auto":
            return self.process_job_auto(job, scan, findings)
        loaded = self.load_for_job(job)
        scores = score_findings(loaded, findings, scan["scan_id"])
        output = self.objects.put("ml-models", scan["scan_id"] + "/scores/" + job.id,
                                  "ml-scores", canonical_json(scores))
        data = {"scan": scan, "status": "COMPLETED", "model_version": loaded.model_version,
                "calibration_version": loaded.calibration_version,
                "threshold": loaded.model.threshold, "alpha": loaded.model.alpha, "scores": output}
        return result_event(job.event, data)

    def hot_model(self, repo_url: str) -> LoadedVersion | None:
        """Собственная модель проекта в реестре (alias project-<ключ>), если опубликована."""
        try:
            record = self.registry.alias(self.model_name, self.mode_cfg.hot_alias_prefix + repo_key(repo_url))
        except RegistryError as exc:
            if getattr(exc, "status", None) == 404:
                return None
            raise
        return self.cached_version(record)

    def process_job_auto(self, job: Job, scan: dict, findings: list[dict]) -> dict:
        repo = scan.get("repo_url", "")
        feedback = self.registry.feedback(repo)
        labels = project_labels(feedback, repo)
        hot = self.hot_model(repo) if len(labels) >= self.mode_cfg.hot_min_labels else None
        catboost = self.load_for_job(job)
        base = "+".join(([self.llm.tag] if self.llm else []) + [catboost.model_version])
        scores, decision = score_findings_auto(findings, scan, catboost, self.llm, self.store, labels,
                                               self.mode_cfg, hot, self.llm_workers,
                                               label_analyzers(feedback, repo), base)
        output = self.objects.put("ml-models", scan["scan_id"] + "/scores/" + job.id,
                                  "ml-scores", canonical_json(scores))
        if decision.mode == "hot":
            version, calibration = hot.model_version, hot.calibration_version
        else:
            parts = [self.llm.tag] if self.llm else []
            parts.append(catboost.model_version)
            version, calibration = "+".join(parts), decision.threshold_source
        data = {"scan": scan, "status": "COMPLETED", "model_version": f"{version}/{decision.mode}",
                "calibration_version": calibration, "threshold": decision.threshold,
                "alpha": self.mode_cfg.alpha, "scores": output, "mode": decision.mode,
                "threshold_llm": decision.threshold_llm, "threshold_catboost": decision.threshold_catboost,
                "threshold_source": decision.threshold_source, "project_labeled": decision.labeled,
                "calibration_labeled": decision.calibration_labeled,
                "calibration_true_llm": decision.calibration_true_llm,
                "calibration_true_catboost": decision.calibration_true_catboost,
                "calibration_needed": decision.needed, "language_model": bool(self.llm),
                "code_epoch": decision.epoch, "fingerprint_survival": decision.survival,
                "modes": {name: {"mode": d.mode, "calibration_true_llm": d.calibration_true_llm,
                                 "calibration_true_catboost": d.calibration_true_catboost,
                                 "threshold_llm": d.threshold_llm, "threshold_catboost": d.threshold_catboost}
                          for name, d in getattr(decision, "per_analyzer", {}).items()}}
        log.info("scan %s scored in %s mode: %s", scan["scan_id"], decision.mode, decision.threshold_source)
        return result_event(job.event, data)

    def failure_event(self, job: Job, error: str) -> dict | None:
        scan = job.event.get("data", {}).get("scan")
        if not isinstance(scan, dict) or scan.get("scan_id") != job.event["correlation_id"]:
            return None
        return result_event(job.event, {"scan": scan, "status": "FAILED", "error": error[:1000],
                                       "model_version": "", "calibration_version": "", "threshold": 0.0,
                                       "alpha": 0.0, "scores": {}})

    def process(self):
        while not self.stop.is_set():
            try:
                job = self.store.claim()
                if job is None:
                    self.stop.wait(0.25)
                    continue
                finished, lost = threading.Event(), threading.Event()
                heartbeat = threading.Thread(target=self.heartbeat, args=(job, finished, lost), daemon=True)
                heartbeat.start()
                try:
                    event = self.process_job(job)
                    if lost.is_set():
                        raise LeaseLost("inference lease was lost")
                    self.store.complete(job, event)
                except Exception as exc:
                    self.record_error("job " + job.id, exc)
                    if not lost.is_set():
                        self.store.fail(job, str(exc), terminal_event=self.failure_event(job, str(exc)),
                                        permanent=isinstance(exc, InvalidJob))
                finally:
                    finished.set()
                    heartbeat.join(timeout=15)
            except Exception as exc:
                self.record_error("processor", exc)
                self.stop.wait(1)

    def heartbeat(self, job: Job, finished: threading.Event, lost: threading.Event):
        while not finished.wait(25):
            try:
                if not self.store.renew(job):
                    lost.set()
                    return
            except Exception as exc:
                self.record_error("heartbeat", exc)
                lost.set()
                return

    def send(self, event: dict):
        completed = threading.Event()
        failure = []

        def callback(error, _message):
            if error is not None:
                failure.append(error)
            completed.set()

        self.producer.produce(event["type"], key=event["correlation_id"].encode(),
                              value=canonical_json(event), on_delivery=callback)
        while not completed.is_set():
            self.producer.poll(0.25)
        if failure:
            raise KafkaException(failure[0])

    def publish(self):
        while not self.stop.is_set():
            try:
                if not self.store.publish_one(self.send):
                    self.stop.wait(0.2)
            except Exception as exc:
                self.record_error("publisher", exc)
                self.stop.wait(1)

    def record_error(self, component: str, exc: Exception):
        self.last_error = f"{component}: {exc}"
        log.error("%s", self.last_error)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    worker = InferenceWorker()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: worker.stop.set())
    worker.run()


if __name__ == "__main__":
    main()
