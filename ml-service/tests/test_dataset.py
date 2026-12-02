from pathlib import Path

import pandas as pd

from dataset import load_dataset


def test_uncertain_real_warning_is_excluded(tmp_path, dataset):
    # Берём настоящий набор Juliet и меняем только ответ на одно предупреждение.
    source = Path(__file__).resolve().parents[1] / "data" / "juliet-c-clang18-v1.csv"
    frame = pd.read_csv(source, keep_default_na=False)
    frame.loc[0, "label"] = "uncertain"
    path = tmp_path / "juliet-with-uncertainty.csv"
    frame.to_csv(path, index=False)
    actual = load_dataset(str(path)).frame
    expected = dataset.frame.iloc[1:].reset_index(drop=True)
    pd.testing.assert_frame_equal(actual, expected)
