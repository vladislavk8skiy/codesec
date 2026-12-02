"""Файловый реестр версий модели.

Каждая версия — каталог models/<version>/ (model.joblib + metadata.json:
набор данных, его хеш, метрики, порог); активная версия записана в
models/registry.json.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

import joblib

MODELS_DIR = os.environ.get("MODELS_DIR", os.path.join(os.path.dirname(__file__), "models"))
REGISTRY_FILE = os.path.join(MODELS_DIR, "registry.json")


@dataclass
class LoadedModel:
    version: str
    model: Any
    dataset: dict
    metrics: dict
    trained_at: str


def _read_registry() -> dict:
    if not os.path.exists(REGISTRY_FILE):
        return {"active_version": None, "versions": {}}
    with open(REGISTRY_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _write_registry(data: dict) -> None:
    os.makedirs(MODELS_DIR, exist_ok=True)
    tmp_path = REGISTRY_FILE + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    os.replace(tmp_path, REGISTRY_FILE)


def register_version(version: str, model: Any, dataset: dict, metrics: dict, activate: bool = True) -> str:
    """Сохраняет новую версию модели на диск и обновляет реестр."""
    version_dir = os.path.join(MODELS_DIR, version)
    os.makedirs(version_dir, exist_ok=True)

    model_path = os.path.join(version_dir, "model.joblib")
    joblib.dump(model, model_path)

    trained_at = datetime.now(timezone.utc).isoformat()
    metadata = {
        "version": version,
        "trained_at": trained_at,
        "dataset": dataset,
        "metrics": metrics,
    }
    with open(os.path.join(version_dir, "metadata.json"), "w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2, ensure_ascii=False)

    registry = _read_registry()
    registry.setdefault("versions", {})[version] = {
        "trained_at": trained_at,
        "dataset": dataset.get("version"),
    }
    if activate or registry.get("active_version") is None:
        registry["active_version"] = version
    _write_registry(registry)

    return version


def get_active_version() -> Optional[str]:
    return _read_registry().get("active_version")


def load_model(version: Optional[str] = None) -> LoadedModel:
    """Загружает модель указанной версии (или активную, если не указана)."""
    registry = _read_registry()
    version = version or registry.get("active_version")
    if not version:
        raise FileNotFoundError(
            "В реестре нет активной версии модели. Запустите train.py перед стартом сервиса."
        )

    version_dir = os.path.join(MODELS_DIR, version)
    model_path = os.path.join(version_dir, "model.joblib")
    metadata_path = os.path.join(version_dir, "metadata.json")

    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Файл модели не найден: {model_path}")

    model = joblib.load(model_path)
    with open(metadata_path, "r", encoding="utf-8") as fh:
        metadata = json.load(fh)

    return LoadedModel(
        version=version,
        model=model,
        dataset=metadata["dataset"],
        metrics=metadata["metrics"],
        trained_at=metadata["trained_at"],
    )
