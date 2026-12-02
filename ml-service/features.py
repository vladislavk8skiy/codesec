"""Признаки предупреждения статического анализатора для модели разметки.

Одни и те же признаки строятся при обучении (из CSV набора, подготовленного
code/experiments/juliet/label.py) и при работе сервиса (из FindingFeatures,
которые ядро извлекает из SARIF и исходного кода). Названия колонок совпадают
с колонками набора.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

import pandas as pd

from feature_normalization import normalize_code, normalize_message

FEATURE_SCHEMA_VERSION = "warning-context-v2"
LEGACY_FEATURE_SCHEMA_VERSION = "warning-context-v1"
FEATURE_PREPROCESSING_VERSION = FEATURE_SCHEMA_VERSION

CAT_FEATURES = ["analyzer", "rule"]
NUM_FEATURES = ["flow_length", "flow_lines"]
TEXT_FEATURES = ["message", "code", "flow_code"]
FEATURES = CAT_FEATURES + NUM_FEATURES + TEXT_FEATURES

# CatBoost не принимает пустые текстовые значения.
EMPTY_TEXT = "_"


def _get(f: Any, name: str):
    if isinstance(f, Mapping):
        return f.get(name)
    return getattr(f, name, None)


def frame_from_requests(features: Iterable[Any]) -> pd.DataFrame:
    """FindingFeatures (protobuf) или dict с теми же полями → таблица признаков."""
    rows = []
    for f in features:
        rows.append({
            "analyzer": _get(f, "analyzer") or "",
            "rule": _get(f, "rule_id") or "",
            "flow_length": int(_get(f, "flow_length") or 0),
            "flow_lines": int(_get(f, "flow_lines") or 0),
            "message": _get(f, "message") or "",
            "code": _get(f, "code_line") or "",
            "flow_code": _get(f, "flow_code") or "",
        })
    # Keep raw typed inputs until the model selects its recorded feature policy.
    return prepare(pd.DataFrame(rows, columns=FEATURES),
                   preprocessing_version=LEGACY_FEATURE_SCHEMA_VERSION)


def prepare(df: pd.DataFrame, *, preprocessing_version: str = FEATURE_SCHEMA_VERSION) -> pd.DataFrame:
    """Приводит типы и заполняет пустые значения; возвращает только признаки."""
    if preprocessing_version not in (FEATURE_SCHEMA_VERSION, LEGACY_FEATURE_SCHEMA_VERSION):
        raise ValueError("unsupported feature preprocessing version: " + preprocessing_version)
    out = df[FEATURES].copy()
    for c in CAT_FEATURES:
        out[c] = out[c].fillna("").astype(str)
    for c in NUM_FEATURES:
        out[c] = pd.to_numeric(out[c], errors="coerce").fillna(0).astype(int)
    for c in TEXT_FEATURES:
        out[c] = out[c].fillna("").astype(str).str.strip().replace("", EMPTY_TEXT)
    if preprocessing_version == FEATURE_SCHEMA_VERSION:
        out["message"] = out["message"].map(normalize_message).replace("", EMPTY_TEXT)
        for column in ("code", "flow_code"):
            out[column] = out[column].map(lambda value: EMPTY_TEXT if value == EMPTY_TEXT else normalize_code(value)).replace("", EMPTY_TEXT)
    return out
