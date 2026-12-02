"""Evaluate real Juliet warning CSVs through the canonical ML pipeline.

The same feature policy, leakage-safe grouping, classifier and conformal
threshold are used by ml-service/train.py and publication. This command never
publishes or activates a model. Results describe Juliet, not transfer to an
unseen industrial project.

    python3 train_eval.py --iterations 500 --seed 42 warnings.csv [more.csv ...]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
import sys
import tempfile

ML_ROOT = Path(__file__).resolve().parents[2] / "ml-service"
sys.path.insert(0, str(ML_ROOT))

from dataset import load_dataset
from mlops import feature_schema
from train import cross_validate, fit_one, metrics, partition_dataset


def load_inputs(paths: list[Path]):
    """Keep source rows unchanged; use the canonical loader for every input mode."""
    if len(paths) == 1:
        return load_dataset(str(paths[0]))
    fields: list[str] = []
    rows: list[dict] = []
    for path in paths:
        with path.open(newline="", encoding="utf-8") as stream:
            reader = csv.DictReader(stream)
            if reader.fieldnames is None:
                raise ValueError(f"CSV has no header: {path}")
            for name in reader.fieldnames:
                if name not in fields:
                    fields.append(name)
            rows.extend(reader)
    with tempfile.TemporaryDirectory(prefix="juliet-eval-") as directory:
        merged = Path(directory) / "combined-juliet.csv"
        with merged.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
        return load_dataset(str(merged))


def partition_summary(frame) -> dict:
    return {"rows": len(frame), "true": int(frame["y"].sum()),
            "false": int((1 - frame["y"]).sum()),
            "components": int(frame["group"].nunique()),
            "source_testcases": int(frame["testcase"].nunique())}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", nargs="+", type=Path)
    parser.add_argument("--alpha", type=float, default=0.05)
    parser.add_argument("--iterations", type=int, default=500)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--language", action="append", default=None)
    parser.add_argument("--folds", type=int, default=5)
    parser.add_argument("--no-cv", action="store_true")
    args = parser.parse_args(argv)
    if not 0 < args.alpha < 1 or args.iterations < 1 or args.folds < 2:
        parser.error("0 < alpha < 1, positive iterations and at least 2 folds are required")
    if len({path.resolve() for path in args.csv}) != len(args.csv):
        parser.error("the same CSV path was supplied more than once")
    languages = args.language or ["C"]
    dataset = load_inputs(args.csv)
    training, calibration, holdout = partition_dataset(dataset.frame, args.seed)
    if not args.no_cv and training["group"].nunique() < args.folds:
        parser.error("not enough independent training components for the requested folds")
    model, holdout = fit_one(dataset.frame, args.alpha, languages,
                             args.iterations, args.seed)
    report = {
        "format": "juliet-canonical-evaluation-v2",
        "inputs": [{"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                   for path in args.csv],
        "dataset": {"version": dataset.version, "sha256": dataset.sha256,
                    "rows": len(dataset.frame), "grouping": dataset.grouping},
        "feature_schema": feature_schema(),
        "configuration": {"alpha": args.alpha, "iterations": args.iterations,
                          "seed": args.seed, "languages": languages,
                          "training_only_cv_folds": None if args.no_cv else args.folds,
                          "cv_scope": "training only; final calibration and holdout excluded"},
        "partitions": {"train": partition_summary(training),
                       "calibration": partition_summary(calibration),
                       "holdout": partition_summary(holdout)},
        "holdout": metrics(model, holdout),
        "threshold": model.threshold,
        "limitations": ["Constructed Juliet test programs; not an industrial-project evaluation",
                        "Exact-vector grouping does not prove absence of every semantic near clone",
                        "Empirical holdout recall does not establish a target-project recall guarantee"],
    }
    if not args.no_cv:
        report["training_only_group_kfold"] = cross_validate(
            training, args.alpha, languages, args.iterations, args.seed, folds=args.folds)
    print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
