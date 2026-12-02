"""Leakage regression tests using only the actual preserved Juliet warnings."""
import hashlib
from pathlib import Path

import pandas as pd
import pytest

from dataset import feature_groups, validate_partitions
from features import FEATURE_SCHEMA_VERSION, LEGACY_FEATURE_SCHEMA_VERSION, prepare
from model import conformal_threshold
from train import partition_dataset


def test_real_dataset_has_no_cross_partition_features(dataset):
    parts = dict(zip(('train', 'calibration', 'test'), partition_dataset(dataset.frame, 42), strict=True))
    for version in (LEGACY_FEATURE_SCHEMA_VERSION, FEATURE_SCHEMA_VERSION):
        checks = validate_partitions(parts, preprocessing_version=version)
        assert all(all(count == 0 for count in pair.values()) for pair in checks.values())
    assert sum(len(part) for part in parts.values()) == len(dataset.frame)
    assert all(part.y.nunique() == 2 for part in parts.values())


def test_grouping_uses_no_labels_and_preserves_rows(dataset):
    without_labels = dataset.frame.drop(columns=['label', 'y', 'group'])
    groups, metadata = feature_groups(without_labels)
    pd.testing.assert_series_equal(groups, dataset.frame['group'], check_names=False)
    assert metadata == dataset.grouping
    assert metadata['components'] < metadata['source_groups']
    # The raw dataset remains the same independently of model transformations.
    path = Path(__file__).resolve().parents[1] / 'data/juliet-c-clang18-v1.csv'
    assert hashlib.sha256(path.read_bytes()).hexdigest() == '0308a6c970f420fd9edbb7af9e964b463995931c8f81d3343d369ffdc699ab92'


def test_guard_rejects_reintroduced_real_warning(dataset):
    real_warning = dataset.frame.iloc[[0]]
    with pytest.raises(ValueError, match='data leakage'):
        validate_partitions({'train': real_warning, 'test': real_warning.copy()})


def test_threshold_belongs_to_same_fitted_classifier(small_model, dataset):
    model, _ = small_model
    _, calibration, _ = partition_dataset(dataset.frame, 1)
    scores = model.predict_proba(calibration)
    expected = conformal_threshold(scores[calibration.y.values == 1], model.alpha)
    assert model.threshold == expected
    assert model.preprocessing_version == FEATURE_SCHEMA_VERSION
