"""Feature-policy checks use the saved real Juliet warnings and Clang fixture."""
from pathlib import Path
import re

import pandas as pd
import pytest

from features import (CAT_FEATURES, FEATURES, FEATURE_SCHEMA_VERSION,
                      LEGACY_FEATURE_SCHEMA_VERSION, NUM_FEATURES,
                      frame_from_requests, prepare)
from feature_normalization import normalize_code, normalize_message

MARKER = re.compile(r"\b\w*(?:good|bad|CWE[0-9]+)\w*\b", re.I)


def test_all_real_juliet_features_have_no_label_identifiers(dataset):
    prepared = prepare(dataset.frame)
    raw_affected = dataset.frame.apply(lambda row: any(MARKER.search(str(row[c])) for c in ("message", "code", "flow_code")), axis=1)
    assert raw_affected.any(), "fixture must actually contain the regression"
    assert not prepared.apply(lambda row: any(MARKER.search(str(v)) for v in row), axis=1).any()
    assert list(prepared.columns) == FEATURES
    pd.testing.assert_frame_equal(prepared[CAT_FEATURES + NUM_FEATURES], dataset.frame[CAT_FEATURES + NUM_FEATURES])
    pd.testing.assert_frame_equal(prepare(prepared), prepared)


def test_training_and_both_inference_inputs_share_policy(dataset):
    rows = dataset.frame
    requests = [{"analyzer": r.analyzer, "rule_id": r.rule, "flow_length": r.flow_length,
                 "flow_lines": r.flow_lines, "message": r.message, "code_line": r.code,
                 "flow_code": r.flow_code} for r in rows.itertuples()]
    request_frame = frame_from_requests(requests)
    pd.testing.assert_frame_equal(prepare(request_frame), prepare(rows))
    # The adapter must not erase source information before a legacy bundle can
    # choose its own recorded policy.
    pd.testing.assert_frame_equal(request_frame, prepare(rows, preprocessing_version=LEGACY_FEATURE_SCHEMA_VERSION))


def test_real_user_names_and_juliet_names_share_the_same_token(dataset):
    row = next(row for row in dataset.frame.itertuples() if "goodB2G();" in row.flow_code)
    actual = normalize_code(row.flow_code)
    assert "goodB2G" not in actual and "connectSocket" not in actual
    assert "__id ( )" in actual and "socket (" in actual and "if (" in actual
    assert "recv (" in actual and "sizeof (" in actual
    # Symbol renaming on a real warning tests invariance; labels and warning
    # structure are not changed and no generated dataset is introduced.
    renamed = row.flow_code.replace("goodB2G", "ordinaryHandler").replace("connectSocket", "anotherSocket")
    assert normalize_code(renamed) == actual


def test_actual_diagnostic_prose_and_quoted_names(dataset):
    messages = dataset.frame.message.unique()
    message = next(value for value in messages if "field 'intOne'" in value)
    assert normalize_message(message) == "Access to field '__id' results in a dereference of a null pointer (loaded from variable '__id')"
    assert normalize_message(normalize_message(message)) == normalize_message(message)
    assert normalize_message("Use of memory after it is freed") == "Use of memory after it is freed"


def test_actual_source_comments_strings_and_empty_placeholders():
    fixture = Path(__file__).resolve().parent / "fixtures/cmd.c"
    # This is the original source of the checked-in Clang SARIF fixture.
    source = fixture.read_text()
    normalized = normalize_code(source)
    assert "Учебный" not in normalized and "пример" not in normalized
    assert '"DIR"' not in normalized and '"CMD"' not in normalized
    assert '"__str"' in normalized and "getenv (" in normalized and "system (" in normalized
    assert normalize_code(normalized) == normalized
    raw = frame_from_requests([{}])
    result = prepare(raw)
    assert result.loc[0, "code"] == result.loc[0, "flow_code"] == "_"
    pd.testing.assert_frame_equal(prepare(result), result)


def test_policy_is_explicit_and_unknown_versions_are_rejected(dataset):
    assert FEATURE_SCHEMA_VERSION != LEGACY_FEATURE_SCHEMA_VERSION
    with pytest.raises(ValueError, match="unsupported feature preprocessing version"):
        prepare(dataset.frame, preprocessing_version="unregistered-policy")


def test_real_operators_and_character_escapes_are_preserved(dataset):
    row = next(row for row in dataset.frame.itertuples() if "++" in row.flow_code)
    assert "++" in normalize_code(row.flow_code)
    row = next(row for row in dataset.frame.itertuples() if "'\\0'" in row.flow_code)
    assert "'\\0'" in normalize_code(row.flow_code)
