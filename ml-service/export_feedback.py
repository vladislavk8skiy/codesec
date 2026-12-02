"""Export a versioned snapshot of real expert labels via the registry API.

The default CSV groups by repository, so train.py cannot silently treat warnings
from one project as independent projects. A single-project snapshot needs an
explicit target-project protocol before training or calibration.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from mlops import RegistryClient, canonical_json
from triage_mode import in_calibration

COLUMNS = ["cwe", "testcase", "analyzer", "rule", "flow_length", "flow_lines", "label",
           "message", "code", "flow_code", "repo_url", "fingerprint", "finding_id", "scan_id", "label_revision"]


def latest_binary_records(records: list[dict]) -> list[dict]:
    latest = {}
    for record in records:
        repo = record.get("repo_url", "")
        fingerprint = record.get("fingerprint") or record["finding_id"]
        key = (repo, fingerprint)
        # Revisions are per finding; time orders decisions about the same
        # fingerprint encountered in different scans.
        changed = datetime.fromisoformat(record["changed_at"].replace("Z", "+00:00"))
        if changed.tzinfo is None:
            raise ValueError("feedback timestamp must include a timezone")
        order = (changed, int(record["revision"]), record["finding_id"])
        previous = latest.get(key)
        if previous is None or order > previous[0]:
            latest[key] = (order, record)
    # Filter after choosing the latest answer: a new uncertain/cleared answer
    # must also remove an older definitive answer from the exported dataset.
    return [item[1] for _, item in sorted(latest.items())
            if item[1].get("label") in ("true_positive", "wont_fix", "false_positive")]


def frame_rows(records: list[dict], calibration_fraction: float = 0.0) -> list[dict]:
    """Строки обучающего набора. При calibration_fraction > 0 предупреждения калибровочной
    выборки проекта (хеш репозитория и отпечатка, triage_mode.in_calibration) исключаются:
    по ним рассчитывается конформный порог модели проекта, и её оценки на них должны быть
    получены вне обучения."""
    rows = []
    for record in latest_binary_records(records):
        fingerprint = record.get("fingerprint", "")
        if calibration_fraction > 0 and fingerprint and in_calibration(
                record.get("repo_url", ""), fingerprint, calibration_fraction):
            continue
        finding = record.get("finding")
        if not isinstance(finding, dict):
            raise ValueError(f"feedback {record['finding_id']} has no captured features")
        rows.append({"cwe": finding.get("CWE", ""), "testcase": record["repo_url"],
                     "analyzer": finding.get("Analyzer", ""), "rule": finding.get("RuleID", ""),
                     "flow_length": len(finding.get("DataFlow") or []),
                     "flow_lines": finding.get("FlowLines", 0),
                     # «истинное, но не требующее исправлений кода» — истинное (Y = 1), как в калибровке
                     "label": "true_positive" if record["label"] == "wont_fix" else record["label"],
                     "message": finding.get("Title", ""), "code": finding.get("CodeLine", ""),
                     "flow_code": finding.get("FlowCode", ""), "repo_url": record["repo_url"],
                     "fingerprint": record.get("fingerprint", ""), "finding_id": record["finding_id"],
                     "scan_id": record["scan_id"], "label_revision": record["revision"]})
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description="Export real definitive expert labels and their captured features")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--calibration-fraction", type=float,
                        default=float(os.environ.get("CALIBRATION_FRACTION", "0.25")),
                        help="доля калибровочной выборки, исключаемой из обучения (0 — не исключать)")
    args = parser.parse_args(argv)
    records = RegistryClient().feedback()
    rows = frame_rows(records, args.calibration_fraction)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    metadata = {"format": "expert-feedback-csv-v1", "created_at": datetime.now(timezone.utc).isoformat(),
                "sha256": hashlib.sha256(args.output.read_bytes()).hexdigest(), "rows": len(rows),
                "projects": sorted({row["repo_url"] for row in rows}),
                "source_snapshot_sha256": hashlib.sha256(canonical_json(records)).hexdigest(),
                "grouping": "repository", "deduplication": "latest answer per repository/fingerprint",
                "excluded_labels": ["uncertain", ""], "wont_fix_as": "true_positive",
                "excluded_calibration_fraction": args.calibration_fraction,
                "automatic_training_or_project_calibration": False}
    args.output.with_suffix(args.output.suffix + ".metadata.json").write_bytes(canonical_json(metadata))
    print(json.dumps(metadata, ensure_ascii=False))


if __name__ == "__main__":
    main()
