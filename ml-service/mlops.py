"""Client contracts for the independent model registry and S3 artifacts."""
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass

import joblib

from features import CAT_FEATURES, FEATURES, NUM_FEATURES, TEXT_FEATURES, FEATURE_SCHEMA_VERSION
from model import TriageModel

log = logging.getLogger(__name__)
MAX_ARTIFACT_BYTES = 512 * 1024 * 1024


class RegistryError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def canonical_json(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def feature_schema() -> dict:
    return {"version": FEATURE_SCHEMA_VERSION, "features": FEATURES,
            "categorical": CAT_FEATURES, "numeric": NUM_FEATURES, "text": TEXT_FEATURES}


def verify_artifact(data: bytes, reference: dict) -> None:
    size = reference.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_ARTIFACT_BYTES:
        raise ValueError("invalid artifact size")
    digest = reference.get("sha256", "")
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("invalid artifact digest")
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("artifact size or SHA-256 mismatch")


class RegistryClient:
    def __init__(self, base: str | None = None, token: str | None = None):
        self.base = (base or os.environ.get("MODEL_REGISTRY_URL", "http://model-registry:8080")).rstrip("/")
        parsed = urllib.parse.urlsplit(self.base)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username:
            raise ValueError("invalid model registry URL")
        self.token = token if token is not None else os.environ.get("REGISTRY_READ_TOKEN", "")

    def request(self, method: str, path: str, data: bytes | None = None,
                content_type: str = "application/json", binary: bool = False):
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Authorization": "Bearer " + self.token,
                                              "Content-Type": content_type})
        try:
            with urllib.request.urlopen(req, timeout=60) as response:
                limit = MAX_ARTIFACT_BYTES if binary else 32 * 1024 * 1024
                body = response.read(limit + 1)
                if len(body) > limit:
                    raise ValueError("registry response exceeds size limit")
                return body if binary else json.loads(body)
        except urllib.error.HTTPError as exc:
            # Credentials and uploaded model contents are never included in errors.
            raise RegistryError(exc.code, f"registry {method} {path}: HTTP {exc.code}") from exc

    @staticmethod
    def _name(name: str) -> str:
        return urllib.parse.quote(name, safe="")

    def alias(self, model: str, alias: str = "production") -> dict:
        return self.request("GET", f"/models/{self._name(model)}/aliases/{self._name(alias)}")

    def version(self, model: str, version: int) -> dict:
        return self.request("GET", f"/models/{self._name(model)}/versions/{int(version)}")

    def download(self, version: dict) -> bytes:
        model, number = version["model"], int(version["version"])
        data = self.request("GET", f"/models/{self._name(model)}/versions/{number}/artifact", binary=True)
        verify_artifact(data, version["artifact"])
        return data

    def publish(self, model: str, artifact: bytes, metadata: dict) -> dict:
        boundary = "codesec-" + uuid.uuid4().hex
        prefix = f"--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\n\r\n".encode()
        part = (f"\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"model\"; filename=\"model.joblib\"\r\n"
                "Content-Type: application/octet-stream\r\n\r\n").encode()
        body = prefix + canonical_json(metadata) + part + artifact + f"\r\n--{boundary}--\r\n".encode()
        return self.request("POST", f"/models/{self._name(model)}/versions", body,
                            f"multipart/form-data; boundary={boundary}")

    def activate(self, model: str, version: int, alias: str = "production", *, if_absent: bool = False) -> dict:
        return self.request("PUT", f"/models/{self._name(model)}/aliases/{self._name(alias)}",
                            canonical_json({"version": version, "if_absent": if_absent}))

    def feedback(self, repo_url: str | None = None) -> list[dict]:
        if repo_url:
            return self.request("GET", "/feedback?repo=" + urllib.parse.quote(repo_url, safe=""))
        return self.request("GET", "/feedback")


class ObjectStore:
    def __init__(self):
        import boto3
        from botocore.config import Config
        self.client = boto3.client(
            "s3", endpoint_url=os.environ.get("S3_ENDPOINT", "http://s3:8333"),
            aws_access_key_id=os.environ["S3_ACCESS_KEY"],
            aws_secret_access_key=os.environ["S3_SECRET_KEY"], region_name="us-east-1",
            config=Config(connect_timeout=10, read_timeout=60, retries={"max_attempts": 3},
                          s3={"addressing_style": "path"}))

    def get(self, ref: dict) -> bytes:
        if not isinstance(ref.get("size"), int) or not 0 <= ref["size"] <= MAX_ARTIFACT_BYTES:
            raise ValueError("invalid artifact size")
        obj = self.client.get_object(Bucket=ref["bucket"], Key=ref["key"])
        with obj["Body"] as body:
            data = body.read(ref["size"] + 1)
        verify_artifact(data, ref)
        return data

    def put(self, bucket: str, prefix: str, kind: str, data: bytes,
            content_type: str = "application/json") -> dict:
        digest = hashlib.sha256(data).hexdigest()
        key = prefix.rstrip("/") + "/" + digest
        self.client.put_object(Bucket=bucket, Key=key, Body=data, ContentType=content_type,
                               Metadata={"sha256": digest, "artifact-kind": kind})
        return {"kind": kind, "bucket": bucket, "key": key, "sha256": digest,
                "size": len(data), "content_type": content_type}


@dataclass
class LoadedVersion:
    record: dict
    model: TriageModel

    @property
    def model_version(self) -> str:
        return f"{self.record['model']}/{self.record['version']}"

    @property
    def calibration_version(self) -> str:
        return self.record["metadata"]["calibration"]["version"]


def load_version(client: RegistryClient, record: dict) -> LoadedVersion:
    metadata = record["metadata"]
    if metadata.get("bundle_format") != "triage-model-joblib-v1":
        raise ValueError("unsupported model bundle format")
    if metadata.get("feature_schema") != feature_schema():
        raise ValueError("model feature schema is incompatible with this inference service")
    if metadata["calibration"].get("model_sha256") != record["artifact"]["sha256"]:
        raise ValueError("calibration does not reference this model artifact")
    calibration = metadata["calibration"]
    for key in ("threshold", "alpha"):
        value = calibration.get(key)
        if not isinstance(value, (int, float)) or isinstance(value, bool) or not 0.0 <= value <= 1.0:
            raise ValueError(f"calibration {key} is invalid")
    # joblib is pickle: loading executes code chosen by whoever published the bundle.
    # SHA-256 only proves the bytes match the publisher's own metadata, so the trust
    # boundary is the registry write token. MODEL_TRUSTED_SHA256 narrows it further to an
    # explicit allowlist of bundles approved out of band.
    trusted = {h.strip().lower() for h in os.environ.get("MODEL_TRUSTED_SHA256", "").split(",") if h.strip()}
    if trusted and record["artifact"]["sha256"].lower() not in trusted:
        raise ValueError("model artifact is not in MODEL_TRUSTED_SHA256")
    data = client.download(record)
    model = joblib.load(io.BytesIO(data))
    if not isinstance(model, TriageModel):
        raise ValueError("registry artifact is not a TriageModel")
    if getattr(model, "preprocessing_version", None) != FEATURE_SCHEMA_VERSION:
        raise ValueError("model preprocessing version does not match metadata")
    if (model.threshold != metadata["calibration"]["threshold"] or
            model.alpha != metadata["calibration"]["alpha"]):
        raise ValueError("model and calibration metadata differ")
    return LoadedVersion(record=record, model=model)


def finding_features(finding: dict) -> dict:
    """Canonical Go Finding snapshot -> the same inputs used by gRPC scoring."""
    return {"analyzer": finding.get("Analyzer", ""), "rule_id": finding.get("RuleID", ""),
            "message": finding.get("Title", ""), "language": finding.get("Language", ""),
            "flow_length": len(finding.get("DataFlow") or []),
            "flow_lines": finding.get("FlowLines", 0), "code_line": finding.get("CodeLine", ""),
            "flow_code": finding.get("FlowCode", "")}
