"""Обучение модели разметки на наборе размеченных предупреждений.

Разбиение по группам (базовый тест-кейс Juliet): варианты одного тест-кейса
не попадают в разные части. Части: обучение / калибровка порога / проверка.
Метрики на проверочной части и средние по 5 фолдам GroupKFold сохраняются в
реестр вместе с версией и хешем набора.

    python3 train.py --dataset data/juliet-c-clang18-v1.csv --version v2.0.0
"""
from __future__ import annotations

import argparse
import json
import sys

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import GroupKFold, GroupShuffleSplit

import registry
from dataset import load_dataset, validate_partitions
from model import TriageModel


def split_groups(df, test_size, seed):
    if df["group"].nunique() < 2:
        raise ValueError("at least two independent components are needed for a split")
    tr, te = next(GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
                  .split(df, df["y"], df["group"]))
    return df.iloc[tr], df.iloc[te]


def metrics(model: TriageModel, test) -> dict:
    p = model.predict_proba(test)
    y = test["y"].values
    keep = p >= model.threshold
    out = {
        "n": int(len(y)), "n_true": int(y.sum()), "n_false": int((1 - y).sum()),
        "recall_true_at_threshold": float(keep[y == 1].mean()) if y.sum() else None,
        "false_filtered_at_threshold": float((~keep[y == 0]).mean()) if (1 - y).sum() else None,
    }
    if 0 < y.sum() < len(y):
        out["roc_auc"] = float(roc_auc_score(y, p))
        out["pr_auc_false"] = float(average_precision_score(1 - y, 1 - p))
    return out


def partition_dataset(df, seed):
    train_calib, test = split_groups(df, 0.2, seed)
    train, calib = split_groups(train_calib, 0.25, seed)
    validate_partitions({"train": train, "calibration": calib, "test": test})
    return train, calib, test


def fit_one(df, alpha, languages, iterations, seed):
    train, calib, test = partition_dataset(df, seed)
    model = TriageModel.fit(train, calib, alpha, languages, iterations, seed)
    return model, test


def cross_validate(df, alpha, languages, iterations, seed, folds=5) -> dict:
    per_fold = []
    for tr, te in GroupKFold(n_splits=folds).split(df, df["y"], df["group"]):
        train_calib, test = df.iloc[tr], df.iloc[te]
        train, calib = split_groups(train_calib, 0.25, seed)
        validate_partitions({"train": train, "calibration": calib, "test": test})
        m = TriageModel.fit(train, calib, alpha, languages, iterations, seed)
        per_fold.append(metrics(m, test))
    keys = ["roc_auc", "pr_auc_false", "recall_true_at_threshold", "false_filtered_at_threshold"]
    return {k: {"mean": float(np.mean([f[k] for f in per_fold if f.get(k) is not None])),
                "min": float(np.min([f[k] for f in per_fold if f.get(k) is not None])),
                "max": float(np.max([f[k] for f in per_fold if f.get(k) is not None]))}
            for k in keys}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Обучение модели разметки предупреждений")
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--alpha", type=float, default=0.05, help="1 − целевая полнота истинных")
    ap.add_argument("--language", action="append", default=None,
                    help="язык анализируемого кода в наборе (по умолчанию C)")
    ap.add_argument("--iterations", type=int, default=500)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--no-cv", action="store_true", help="без GroupKFold (быстрее)")
    a = ap.parse_args(argv)
    languages = a.language or ["C"]

    ds = load_dataset(a.dataset)
    df = ds.frame
    print(f"[train] набор {ds.version}: {len(df)} предупреждений, истинных {df.y.sum()}, "
          f"ложных {(1 - df.y).sum()}, групп {df.group.nunique()}")

    model, test = fit_one(df, a.alpha, languages, a.iterations, a.seed)
    m = {"holdout": metrics(model, test), "threshold": model.threshold, "alpha": a.alpha}
    if not a.no_cv:
        selection_train, _, _ = partition_dataset(df, a.seed)
        m["training_only_group_kfold_5"] = cross_validate(selection_train, a.alpha, languages, a.iterations, a.seed)
    print(json.dumps(m, ensure_ascii=False, indent=2))

    registry.register_version(
        a.version, model,
        dataset={"version": ds.version, "sha256": ds.sha256, "rows": int(len(df)),
                 "true": int(df.y.sum()), "false": int((1 - df.y).sum()),
                 "cwe": sorted(df["cwe"].unique().tolist()), "grouping": ds.grouping},
        metrics=m,
    )
    print(f"[train] версия {a.version} сохранена и активирована")
    return 0


if __name__ == "__main__":
    sys.exit(main())
