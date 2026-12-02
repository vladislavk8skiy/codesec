import numpy as np

from model import conformal_threshold


def test_conformal_threshold_definition():
    # p = 0.05, 0.10, …, 1.00 (n = 20); s = 1 − p; α = 0.1 → k = ⌈21·0.9⌉ = 19;
    # 19-я по возрастанию s = 0.90 → порог 1 − 0.90 = 0.10
    p = np.arange(1, 21) / 20
    assert abs(conformal_threshold(p, 0.1) - 0.10) < 1e-12


def test_conformal_threshold_too_few_points():
    # n = 5, α = 0.05 → k = ⌈6·0.95⌉ = 6 > 5: гарантию дать нельзя
    assert conformal_threshold(np.array([0.9, 0.8, 0.95, 0.7, 0.99]), 0.05) == 0.0
    assert conformal_threshold(np.array([]), 0.05) == 0.0


def test_model_on_real_dataset(small_model):
    model, test = small_model
    assert 0.0 <= model.threshold <= 1.0
    p = model.predict_proba(test)
    assert p.shape == (len(test),) and np.all((p >= 0) & (p <= 1))
    # на проверочной части модель должна отличать истинные от ложных
    y = test["y"].values
    assert p[y == 1].mean() > p[y == 0].mean()


def test_applicability(small_model):
    model, _ = small_model
    assert model.applicable("clang", "unix.Malloc", "C")
    assert not model.applicable("Semgrep OSS", "unix.Malloc", "C")
    assert not model.applicable("clang", "unix.Malloc", "Go")
    # проверки, которой нет в наборе, модель не оценивает
    assert not model.applicable("clang", "security.insecureAPI.strcpy", "C")
