"""Обучающий набор: размеченные предупреждения статических анализаторов.

Набор строится скриптом code/experiments/juliet/build_dataset.sh (описание —
data/README.md). Каждая строка — одно предупреждение с меткой
true_positive / false_positive и признаками контекста.
Промежуточная метка uncertain не задаёт класс и исключается до разбиения
на обучение, калибровку и тест. Загрузки экспертных меток из БД пока нет.
"""
from __future__ import annotations

import hashlib
import os
import json
from collections import defaultdict
from dataclasses import dataclass

import pandas as pd

from features import FEATURE_SCHEMA_VERSION, prepare

REQUIRED = ["cwe", "testcase", "analyzer", "rule", "flow_length", "flow_lines",
            "label", "message", "code", "flow_code"]
LABELS = {"true_positive": 1, "false_positive": 0}


@dataclass
class Dataset:
    version: str   # имя файла без расширения
    sha256: str
    frame: pd.DataFrame  # y, source_group (testcase), group (leakage-safe component)
    grouping: dict


GROUPING_VERSION = "testcase-and-exact-features-v2"


def feature_groups(df: pd.DataFrame, preprocessing_version: str = FEATURE_SCHEMA_VERSION) -> tuple[pd.Series, dict]:
    """Keep source families and identical model inputs in a single partition.

    Uses no labels or learned statistics. All rows are preserved, including
    conflicting labels for identical inputs; this is partition hygiene only.
    """
    source = df["testcase"].astype(str)
    parents = {name: name for name in source.unique()}
    def find(name):
        while parents[name] != name:
            parents[name] = parents[parents[name]]
            name = parents[name]
        return name
    def union(a, b):
        a, b = find(a), find(b)
        if a != b:
            parents[max(a,b)] = min(a,b)
    first = {}
    prepared = prepare(df, preprocessing_version=preprocessing_version)
    for family, vector in zip(source, prepared.itertuples(index=False, name=None), strict=True):
        vector = tuple(vector)
        if vector in first:
            union(family, first[vector])
        else:
            first[vector] = family
    members = defaultdict(list)
    for family in sorted(parents):
        members[find(family)].append(family)
    component_ids = {component: hashlib.sha256(json.dumps(names, separators=(",", ":")).encode()).hexdigest()
                     for component, names in members.items()}
    groups = source.map(lambda family: component_ids[find(family)])
    return groups, {"version": GROUPING_VERSION, "preprocessing": preprocessing_version,
                    "source_groups": len(parents), "components": len(members),
                    "max_component_rows": int(groups.value_counts().max()),
                    "unique_feature_vectors": len(first),
                    "label_used_for_grouping": False}


def load_dataset(path: str) -> Dataset:
    df = pd.read_csv(path, keep_default_na=False)
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise ValueError(f"в наборе {path} нет колонок: {missing}")
    df["source_row"] = df.index
    df = df[df["label"].isin(LABELS)].copy()
    if df.empty:
        raise ValueError(f"в наборе {path} нет размеченных предупреждений")
    df["y"] = df["label"].map(LABELS).astype(int)
    df["source_group"] = df["testcase"].astype(str)
    df["group"], grouping = feature_groups(df)
    with open(path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    version = os.path.splitext(os.path.basename(path))[0]
    return Dataset(version=version, sha256=digest, frame=df.reset_index(drop=True), grouping=grouping)


def validate_partitions(parts: dict[str, pd.DataFrame], preprocessing_version: str = FEATURE_SCHEMA_VERSION) -> dict:
    """Reject source-family or complete-input overlap before any model fitting."""
    snapshots = {}
    for name, part in parts.items():
        prepared = prepare(part, preprocessing_version=preprocessing_version)
        snapshots[name] = {
            "groups": set(part["group"]),
            "testcases": set(part["testcase"]),
            "features": set(prepared.itertuples(index=False, name=None)),
        }
    overlaps = {}
    names = list(parts)
    for index, left in enumerate(names):
        for right in names[index + 1:]:
            key = left + "_" + right
            overlap = {kind: len(snapshots[left][kind] & snapshots[right][kind])
                       for kind in ("groups", "testcases", "features")}
            overlaps[key] = overlap
            if any(overlap.values()):
                raise ValueError("data leakage between " + key + ": " + str(overlap))
    return overlaps
