"""Train/evaluate on a real labelled dataset, then publish an immutable version.

Training is an explicit job, independent from the inference image build.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import io
import json
import math
import os
import platform
from pathlib import Path

import joblib

from dataset import load_dataset, validate_partitions
from mlops import RegistryClient, RegistryError, canonical_json, feature_schema
from model import TriageModel
from train import metrics, partition_dataset


def group_snapshot(frame) -> dict:
    groups = sorted(frame["group"].unique().tolist())
    return {"groups": groups, "groups_sha256": hashlib.sha256(canonical_json(groups)).hexdigest(),
            "source_rows": frame["source_row"].tolist(),
            "testcases": sorted(frame["testcase"].unique().tolist()),
            "rows": len(frame), "true": int(frame["y"].sum()),
            "false": int((1 - frame["y"]).sum())}


def train_bundle(path: str, *, alpha: float, iterations: int, seed: int,
                 languages: list[str]) -> tuple[bytes, dict]:
    if not 0 < alpha < 1 or iterations < 1:
        raise ValueError("0 < alpha < 1 and positive iteration count are required")
    ds = load_dataset(path)
    train, calib, test = partition_dataset(ds.frame, seed)
    overlaps = validate_partitions({"train": train, "calibration": calib, "test": test})
    model = TriageModel.fit(train, calib, alpha, languages, iterations, seed)
    evaluation = metrics(model, test)
    artifact = io.BytesIO()
    joblib.dump(model, artifact)
    blob = artifact.getvalue()
    digest = hashlib.sha256(blob).hexdigest()
    partitions = {"train": group_snapshot(train), "calibration": group_snapshot(calib),
                  "test": group_snapshot(test)}
    calibration = {"model_sha256": digest, "threshold": model.threshold, "alpha": model.alpha,
                   "dataset_sha256": ds.sha256, "partition": partitions["calibration"],
                   "procedure": "split-conformal-true-class-v1",
                   "quantile_rank": math.ceil((int(calib.y.sum()) + 1) * (1 - alpha)),
                   "scope": "Juliet holdout; not a target-project calibration"}
    calibration["version"] = hashlib.sha256(canonical_json(calibration)).hexdigest()
    here = Path(__file__).resolve().parent
    sources = {name: hashlib.sha256((here / name).read_bytes()).hexdigest()
               for name in ("publish.py", "train.py", "model.py", "features.py", "dataset.py", "feature_normalization.py")}
    packages = {name: importlib.metadata.version(name)
                for name in ("catboost", "pandas", "scikit-learn", "numpy", "joblib")}
    metadata = {
        "bundle_format": "triage-model-joblib-v1", "feature_schema": feature_schema(),
        "dataset": {"version": ds.version, "sha256": ds.sha256, "rows": len(ds.frame),
                    "true": int(ds.frame.y.sum()), "false": int((1 - ds.frame.y).sum()),
                    "cwe": sorted(ds.frame.cwe.unique().tolist()), "grouping": ds.grouping},
        "evaluation": {"holdout": evaluation, "partitions": partitions, "overlap_check": overlaps,
                       "limitations": ["Juliet constructed test programs", "lexical anonymization does not remove structural Juliet templates",
                                       "no real-project transfer validation or recall guarantee established"]},
        "training": {"seed": seed, "iterations": iterations, "thread_count": 2, "depth": 6, "learning_rate": 0.08,
                     "languages": languages, "source_sha256": sources, "packages": packages,
                     "python": platform.python_version(), "source_revision": os.getenv("SOURCE_REVISION", "unknown")},
        "calibration": calibration,
    }
    return blob, metadata


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Publish a model to the independent registry")
    parser.add_argument("--dataset", default="data/juliet-c-clang18-v1.csv")
    parser.add_argument("--model", default=os.getenv("MODEL_NAME", "warning-triage"))
    parser.add_argument("--alias", default=os.getenv("MODEL_ALIAS", "production"))
    parser.add_argument("--if-missing", action="store_true", help="Bootstrap an absent alias; never replace an existing alias")
    parser.add_argument("--activate", action="store_true", help="Explicitly replace the selected alias after publication")
    parser.add_argument("--alpha", type=float, default=0.05)
    parser.add_argument("--iterations", type=int, default=500)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--language", action="append", default=None)
    args = parser.parse_args(argv)
    if args.if_missing and args.activate:
        parser.error("--if-missing and --activate are mutually exclusive")
    client = RegistryClient(token=os.environ.get("REGISTRY_WRITE_TOKEN", ""))
    if args.if_missing:
        try:
            record = client.alias(args.model, args.alias)
        except RegistryError as exc:
            if exc.status != 404:
                raise
        else:
            print(json.dumps({"status": "already_present", "model": record["model"], "version": record["version"]}))
            return 0
    blob, metadata = train_bundle(args.dataset, alpha=args.alpha, iterations=args.iterations,
                                  seed=args.seed, languages=args.language or ["C"])
    record = client.publish(args.model, blob, metadata)
    activated = False
    if args.if_missing or args.activate:
        try:
            client.activate(args.model, record["version"], args.alias, if_absent=args.if_missing)
            activated = True
        except RegistryError as exc:
            if not (args.if_missing and exc.status == 409):
                raise
    print(json.dumps({"status": "published", "model": record["model"], "version": record["version"],
                      "activated": activated, "artifact": record["artifact"],
                      "calibration_version": metadata["calibration"]["version"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
