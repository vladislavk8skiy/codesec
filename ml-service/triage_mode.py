"""Автоматический выбор режима разметки по накопленной разметке проекта (глава 2, подраздел 2.5).

Режимы:

* холодный — истинных предупреждений калибровочной выборки проекта с оценкой меньше
  n_min(α) = ⌈1/α⌉ − 1 (19 при α = 0,05).
  - с языковой моделью: оценка LLM и порог, перенесённый с проекта с проверенными метками
    (Linux 6.9.6, SAFP-Bench-C; для Qwen3.8-27B «≤ 0,7», в модуле строгое «p < 0,8»);
  - без языковой модели: оценка CatBoost показывается для сортировки, подсказки нет;
    эксперт «прогревает» проект, размечая калибровочную выборку.
* тёплый — порог (2.5) по истинным предупреждениям калибровочной выборки самого проекта:
  - без языковой модели — по оценкам CatBoost;
  - с языковой моделью — отдельные пороги LLM и CatBoost, подсказка «вероятно ложное»
    только при согласии обеих откалиброванных оценок. Истинное предупреждение сохраняется,
    если его сохраняет хотя бы одна оценка, поэтому P(сохранено) ≥ 1 − α для каждой из них.
Режим определяется для пары «проект — анализатор»: решения по предупреждениям одного
анализатора не калибруют порог для предупреждений другого (например, подключённого позже).

* горячий — собственная модель проекта в реестре (alias `project-<ключ>`) при не менее
  HOT_MIN_LABELS решений эксперта.

Действующие решения: если в запуске сохранилось меньше REWRITE_SURVIVAL отпечатков предыдущего
запуска (код в основном переписан), начинается новая «эпоха», и для режима и порога учитываются
только решения по отпечаткам, встречавшимся в ней. Обычные исправления эпоху не меняют.

Калибровочная выборка — предупреждения, отобранные по хешу (репозиторий, отпечаток), т. е.
независимо от оценок моделей; только решения по ним используются для порога. Иначе порядок
просмотра, подсказанный моделью, смещал бы калибровку (нарушение взаимозаменяемости).
Та же функция реализована в оркестраторе (internal/calibration) для отметки в интерфейсе.

Численные результаты ML-003 (трек A) относятся к холодному режиму с языковой моделью
Qwen3.8-27B. Для режима без языковой модели и для правила согласия в тёплом режиме
гарантия (2.6) сохраняется по построению, а доля отсеянных ложных не измерялась.
"""
from __future__ import annotations

import hashlib
import math
import os
from dataclasses import dataclass, field

from model import conformal_rank, conformal_threshold

LABEL_TRUE, LABEL_FALSE = "true_positive", "false_positive"
LABEL_WONT_FIX = "wont_fix"     # истинное, но не требующее исправлений кода: в калибровке — истинное


def min_calibration(alpha: float) -> int:
    """n_min(α) = min{n: ⌈(n + 1)(1 − α)⌉ ≤ n} = ⌈1/α⌉ − 1 (формула 2.7)."""
    n = 1
    while conformal_rank(n, alpha) > n:
        n += 1
    return n


def repo_key(repo_url: str) -> str:
    return hashlib.sha256(repo_url.encode()).hexdigest()[:12]


def calibration_u(repo_url: str, fingerprint: str) -> float:
    """Псевдослучайное число в [0; 1), не зависящее от оценок моделей."""
    h = hashlib.sha256((repo_url + "\n" + fingerprint).encode()).digest()
    return int.from_bytes(h[:8], "big") / 2.0 ** 64


def in_calibration(repo_url: str, fingerprint: str, fraction: float) -> bool:
    return calibration_u(repo_url, fingerprint) < fraction


@dataclass
class ModeConfig:
    alpha: float = 0.05
    cold_threshold: float = 0.8
    cold_threshold_source: str = "transferred: Linux 6.9.6 SAFP-Bench-C, rule R2, Qwen3.8-27B"
    hot_min_labels: int = 1000
    hot_alias_prefix: str = "project-"
    calibration_fraction: float = 0.25
    # языки, на которых измерен перенесённый порог холодного режима (ML-003: C); для остальных
    # в холодном режиме оценка языковой модели служит только для сортировки
    cold_languages: tuple = ("C",)
    rewrite_survival: float = 0.3      # новая эпоха, если сохранилось меньше этой доли отпечатков
    rewrite_min_previous: int = 20

    @staticmethod
    def from_env() -> "ModeConfig":
        return ModeConfig(alpha=float(os.environ.get("TRIAGE_ALPHA", "0.05")),
                          cold_threshold=float(os.environ.get("LLM_COLD_THRESHOLD", "0.8")),
                          cold_threshold_source=os.environ.get("LLM_COLD_THRESHOLD_SOURCE",
                                                               ModeConfig.cold_threshold_source),
                          hot_min_labels=int(os.environ.get("HOT_MIN_LABELS", "1000")),
                          calibration_fraction=float(os.environ.get("CALIBRATION_FRACTION", "0.25")),
                          cold_languages=tuple(x.strip() for x in os.environ.get("LLM_COLD_LANGUAGES", "C").split(",") if x.strip()),
                          rewrite_survival=float(os.environ.get("REWRITE_SURVIVAL", "0.3")),
                          rewrite_min_previous=int(os.environ.get("REWRITE_MIN_PREVIOUS", "20")))


def effective_labels(labels: dict[str, str], epoch: int, epoch_fps: set[str] | None) -> dict[str, str]:
    """Действующие решения L_eff: в первой эпохе — все (переработки не обнаружено),
    затем — только по отпечаткам, встречавшимся после начала текущей эпохи."""
    if epoch <= 1 or epoch_fps is None:
        return dict(labels)
    return {fp: v for fp, v in labels.items() if fp in epoch_fps}


def label_analyzers(feedback: list[dict], repo_url: str) -> dict[str, str]:
    """Анализатор каждого размеченного отпечатка (из снимка предупреждения в решении эксперта)."""
    out: dict[str, str] = {}
    for r in feedback:
        if r.get("repo_url") != repo_url:
            continue
        fp = r.get("fingerprint") or r.get("finding_id")
        analyzer = (r.get("finding") or {}).get("Analyzer") or ""
        if fp and analyzer:
            out[fp] = analyzer
    return out


def project_labels(feedback: list[dict], repo_url: str) -> dict[str, str]:
    """Действующее экспертное решение по отпечатку для репозитория.

    Сначала берётся последний ответ по отпечатку (любой, включая «недостаточно оснований» и снятие
    метки), затем остаются только окончательные категории. Поэтому решение, которое
    эксперт позже снял или заменил на «недостаточно оснований», в калибровку не попадает (аудит A-04).
    «Истинное, но не требующее исправлений кода» относится к истинным (аудит A-17)."""
    latest: dict[str, tuple] = {}
    for r in feedback:
        if r.get("repo_url") != repo_url:
            continue
        fp = r.get("fingerprint") or r.get("finding_id")
        if not fp:
            continue
        order = (str(r.get("changed_at", "")), int(r.get("revision", 0)), str(r.get("finding_id", "")))
        if fp not in latest or order > latest[fp][0]:
            latest[fp] = (order, r.get("label") or "")
    out = {}
    for fp, (_, label) in latest.items():
        if label in (LABEL_TRUE, LABEL_WONT_FIX):
            out[fp] = LABEL_TRUE
        elif label == LABEL_FALSE:
            out[fp] = LABEL_FALSE
    return out


def calibration_prefix(repo_url: str, population: list[str], labels: dict[str, str],
                       fraction: float) -> dict[str, str]:
    """Размеченный без пропусков префикс калибровочной выборки в порядке u.

    population — отпечатки предупреждений (текущего запуска данного анализатора).
    Калибровочные отпечатки упорядочиваются по u = calibration_u, не зависящему от оценок
    моделей; учитываются решения от начала этого порядка до первого предупреждения без
    окончательного решения. Интерфейс показывает калибровочные предупреждения в том же
    порядке, поэтому учитываемое подмножество не отбирается по оценке модели (аудит A-02)."""
    calib = sorted({fp for fp in population if fp and in_calibration(repo_url, fp, fraction)},
                   key=lambda fp: calibration_u(repo_url, fp))
    out = {}
    for fp in calib:
        label = labels.get(fp)
        if label not in (LABEL_TRUE, LABEL_FALSE):
            break
        out[fp] = label
    return out


@dataclass
class ModeDecision:
    mode: str                          # cold | warm | hot
    threshold_llm: float | None        # подсказка при p_llm < threshold_llm
    threshold_catboost: float | None   # подсказка при p_catboost < threshold_catboost
    threshold_source: str
    labeled: int = 0
    calibration_labeled: int = 0
    calibration_true_llm: int = 0
    calibration_true_catboost: int = 0
    needed: int = 0
    epoch: int = 1
    survival: float | None = None
    notes: list[str] = field(default_factory=list)
    per_analyzer: dict = field(default_factory=dict)

    @property
    def threshold(self) -> float:
        """Один порог для совместимости с событием результата (основная оценка)."""
        for t in (self.threshold_llm, self.threshold_catboost):
            if t is not None:
                return float(t)
        return 0.0

    def suggestion(self, p_llm: float | None, p_cb: float | None) -> str:
        """«false_positive» только если все применимые откалиброванные оценки ниже порога."""
        votes = []
        if p_llm is not None and self.threshold_llm is not None:
            votes.append(p_llm < self.threshold_llm)
        if p_cb is not None and self.threshold_catboost is not None:
            votes.append(p_cb < self.threshold_catboost)
        if not votes:
            return ""
        return "false_positive" if all(votes) else "true_positive"


def decide(repo_url: str, labels: dict[str, str], llm_scores: dict[str, float] | None,
           cb_scores: dict[str, float], hot_available: bool, cfg: ModeConfig,
           population: list[str] | None = None,
           hot_scores: dict[str, float] | None = None) -> ModeDecision:
    """labels — экспертные метки проекта; llm_scores (None — языковой модели нет) и cb_scores —
    сохранённые оценки по отпечатку той же версии модели; population — отпечатки, среди
    которых берётся калибровочный префикс (см. calibration_prefix). Без population
    учитываются все размеченные калибровочные предупреждения (прежнее поведение, для тестов)."""
    if population is not None:
        calib = calibration_prefix(repo_url, population, labels, cfg.calibration_fraction)
    else:
        calib = {fp: v for fp, v in labels.items() if in_calibration(repo_url, fp, cfg.calibration_fraction)}
    trues = [fp for fp, v in calib.items() if v == LABEL_TRUE]
    need = min_calibration(cfg.alpha)
    base = dict(labeled=len(labels), calibration_labeled=len(calib), needed=need)
    # горячий режим — только поверх условий тёплого: n+ ≥ n_min и не менее hot_min_labels
    # решений для этой пары «проект — анализатор». Порог модели проекта, как и в тёплом
    # режиме, — конформный по её оценкам истинных калибровочного префикса (аудит A-05);
    # калибровочная выборка в обучение модели проекта не входит (export_feedback.py).
    if hot_available and len(labels) >= cfg.hot_min_labels and len(trues) >= need:
        s_hot = [hot_scores[fp] for fp in trues if hot_scores is not None and fp in hot_scores]
        if len(s_hot) >= need:
            t_hot = conformal_threshold(s_hot, cfg.alpha)
            return ModeDecision("hot", None, t_hot, f"project model, conformal over {len(s_hot)} project "
                                f"calibration true positives, alpha={cfg.alpha}",
                                calibration_true_catboost=len(s_hot), **base)
    s_llm = [llm_scores[fp] for fp in trues if llm_scores is not None and fp in llm_scores]
    s_cb = [cb_scores[fp] for fp in trues if fp in cb_scores]
    t_llm = conformal_threshold(s_llm, cfg.alpha) if len(s_llm) >= need else None
    t_cb = conformal_threshold(s_cb, cfg.alpha) if len(s_cb) >= need else None
    base.update(calibration_true_llm=len(s_llm), calibration_true_catboost=len(s_cb))
    if llm_scores is not None and t_llm is not None:
        src = f"conformal over {len(s_llm)} project calibration true positives (LLM)"
        if t_cb is not None:
            src += f" and {len(s_cb)} (CatBoost), agreement rule"
        return ModeDecision("warm", t_llm, t_cb, src + f", alpha={cfg.alpha}", **base)
    if llm_scores is None and t_cb is not None:
        return ModeDecision("warm", None, t_cb, f"conformal over {len(s_cb)} project calibration true "
                            f"positives (CatBoost), alpha={cfg.alpha}", **base)
    if llm_scores is not None:
        d = ModeDecision("cold", cfg.cold_threshold, None, cfg.cold_threshold_source, **base)
    else:
        d = ModeDecision("cold", None, None, "no suggestions without a language model: "
                         "label the calibration sample", **base)
    d.notes.append(f"{max(len(s_llm), len(s_cb))} scored calibration true positives, {need} needed")
    return d
