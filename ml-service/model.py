"""Модель разметки предупреждений: «истинное / ложное».

Классификатор — градиентный бустинг CatBoost по признакам контекста
предупреждения (features.py). Поверх него — порог, выбранный split-
конформной процедурой по истинным предупреждениям калибровочной выборки:
если калибровочные и новые истинные предупреждения взаимозаменяемы
(exchangeable), доля истинных с оценкой не ниже порога не меньше 1 − α
(Vovk, Gammerman, Shafer, 2005; Angelopoulos, Bates, 2021 — условная по
классу, «мондриановская» форма). Предупреждения ниже порога модуль
предлагает эксперту как вероятно ложные; скрывать их автоматически не
предполагается (ГОСТ Р 71207-2024, п. 5.5).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from catboost import CatBoostClassifier, Pool

from features import (CAT_FEATURES, FEATURES, TEXT_FEATURES, FEATURE_SCHEMA_VERSION,
                      LEGACY_FEATURE_SCHEMA_VERSION, prepare)


def conformal_threshold(p_true_calib: np.ndarray, alpha: float) -> float:
    """Порог для p(истинное) по истинным предупреждениям калибровочной выборки.

    Оценка несоответствия s = 1 − p. q — k-я по возрастанию из n значений s,
    k = ⌈(n + 1)(1 − α)⌉. Порог t = 1 − q: новое истинное предупреждение
    получает p ≥ t с вероятностью не меньше 1 − α. Если k > n (мало
    калибровочных точек), гарантию дать нельзя и порог равен 0 — модель
    ничего не предлагает считать ложным.
    """
    # Порог равен самой оценке p k-го по убыванию истинного предупреждения: это то же
    # 1 − s_(k), но без вычитания с плавающей точкой (1 − (1 − 0,3) = 0,30000000000000004
    # сделало бы узел шкалы языковой модели «ложным», аудит A-03).
    p = np.sort(np.asarray(p_true_calib, dtype=float))[::-1]
    n = len(p)
    if n == 0:
        return 0.0
    k = conformal_rank(n, alpha)
    if k > n:
        return 0.0
    return float(p[k - 1])


def conformal_rank(n: int, alpha: float) -> int:
    """k = ⌈(n + 1)(1 − α)⌉ с защитой от погрешности: 20·0,95 не должно дать 19,000000000000004."""
    return math.ceil((n + 1) * (1.0 - alpha) - 1e-9)


def _pool(x: pd.DataFrame, y=None) -> Pool:
    return Pool(x, y, cat_features=CAT_FEATURES, text_features=TEXT_FEATURES)


@dataclass
class TriageModel:
    classifier: CatBoostClassifier
    threshold: float
    alpha: float
    analyzers: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)
    preprocessing_version: str = field(default_factory=lambda: FEATURE_SCHEMA_VERSION)

    @staticmethod
    def fit(train: pd.DataFrame, calib: pd.DataFrame, alpha: float,
            languages: list[str], iterations: int = 500, seed: int = 42,
            preprocessing_version: str = FEATURE_SCHEMA_VERSION) -> "TriageModel":
        clf = CatBoostClassifier(iterations=iterations, depth=6, learning_rate=0.08,
                                 random_seed=seed, thread_count=2, verbose=False, allow_writing_files=False)
        clf.fit(_pool(prepare(train, preprocessing_version=preprocessing_version), train["y"]))
        p_cal = clf.predict_proba(_pool(prepare(calib, preprocessing_version=preprocessing_version)))[:, 1]
        thr = conformal_threshold(p_cal[calib["y"].values == 1], alpha)
        return TriageModel(classifier=clf, threshold=thr, alpha=alpha,
                           analyzers=sorted(set(train["analyzer"])),
                           rules=sorted(set(train["rule"])), languages=languages,
                           preprocessing_version=preprocessing_version)

    def predict_proba(self, x: pd.DataFrame) -> np.ndarray:
        if len(x) == 0:
            return np.zeros(0)
        # Old joblib instances lack this field: preserve their original transform.
        version = getattr(self, "preprocessing_version", LEGACY_FEATURE_SCHEMA_VERSION)
        return self.classifier.predict_proba(_pool(prepare(x, preprocessing_version=version)))[:, 1]

    def applicable(self, analyzer: str, rule: str, language: str) -> bool:
        """Модель применима только к анализаторам, проверкам и языкам,
        представленным в обучающем наборе; остальные предупреждения она не
        оценивает (иначе оценка была бы экстраполяцией без основания)."""
        return analyzer in self.analyzers and rule in self.rules and language in self.languages

    def suggest(self, p: float) -> str:
        return "true_positive" if p >= self.threshold else "false_positive"
