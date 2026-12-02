import hashlib
import io
import json
import os
import urllib.error
import uuid

import pytest

from llm_triage import (MAX_REASONING, SYSTEM, SYSTEM_SHA256, LLMClient, LLMConfig, build_prompt, cache_key, parse,
                        reasoning_text, score)
from triage_mode import LABEL_FALSE, LABEL_TRUE, ModeConfig, decide, min_calibration, project_labels

SCAN = {"scan_id": "s1", "repo_url": "https://example.org/p.git"}


def finding(i, lang="C", ftype="SAST", fn=None, fp=None):
    fn = f"body{i}" if fn is None else fn
    return {"ID": str(uuid.UUID(int=i + 1)), "ScanID": "s1", "Type": ftype, "Language": lang,
            "Analyzer": "clang", "RuleID": "core.NullDereference", "CWE": "CWE-476",
            "FilePath": "a.c", "Line": 10, "CodeLine": "p->x = 1;", "Title": "Dereference of null pointer",
            "FunctionName": "f", "FunctionContext": fn, "Fingerprint": fp or f"fp{i}",
            "Callees": [{"kind": "macro", "name": "M", "code": "#define M 1"}]}


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def reply(verdict, conf, reasoning="x", guard="NONE"):
    content = json.dumps({"guard_line": guard, "reasoning": reasoning, "verdict": verdict, "confidence": conf})
    return FakeResponse(json.dumps({"choices": [{"message": {"content": content}}]}).encode())


class FakeOpener:
    def __init__(self, answers):
        self.answers, self.requests = list(answers), []

    def __call__(self, req, timeout):
        self.requests.append(json.loads(req.data))
        a = self.answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a


class FakeStore:
    def __init__(self, project=None, epoch=1, epoch_fps=None):
        self.cache, self.project = {}, dict(project or {})
        self.epoch, self.epoch_fps = epoch, set(epoch_fps or ())

    def observe_scan(self, repo, scan_id, fps, min_previous, survival):
        return self.epoch, None

    def epoch_fingerprints(self, repo, epoch):
        return self.epoch_fps

    def llm_cached(self, key):
        return self.cache.get(key)

    def llm_put(self, key, repo, fp, model, pv, s, verdict, conf, guard, reasoning=""):
        self.cache[key] = {"score": s, "verdict": verdict, "confidence": conf, "guard_line": guard,
                           "reasoning": reasoning}

    def llm_project_scores(self, repo, model, pv):
        return self.project


def client(answers):
    return LLMClient(LLMConfig(base_url="http://llm/v1", model="qwen/qwen3.8-27b"), opener=FakeOpener(answers),
                     sleep=lambda s: None)


def test_score_scale_and_parse():
    assert score("REAL", 5) == 1.0 and score("FALSE", 5) == 0.0 and score("FALSE", 2) == pytest.approx(0.3)
    assert score("MAYBE", 3) is None and score("REAL", "x") is None
    assert parse('text {"verdict": "REAL", "confidence": 4} tail')["confidence"] == 4
    assert parse("no json") == {}


def test_system_prompt_matches_offline_experiment():
    path = os.path.join(os.path.dirname(__file__), "..", "..", "experiments", "2026-11-05-ml-003-pilot", "pilot3.py")
    if not os.path.exists(path):
        pytest.skip("experiment script not in this checkout")
    ns = {}
    src = open(path, encoding="utf-8").read()
    start = src.index('SYSTEM = """')
    exec(src[start:src.index('"""', start + 12) + 3], ns)
    assert ns["SYSTEM"] == SYSTEM


def test_prompt_bytes_unchanged_by_reasoning_display():
    """Показ обоснования не меняет запрос: значения сняты с базовой версии (до 26.11.2026).

    Порог холодного режима измерен для этой версии запроса, поэтому SYSTEM, текст запроса,
    тело HTTP-запроса и ключ кеша должны совпадать побайтно."""
    assert SYSTEM_SHA256 == "bb3d90b0f97fe7ced6d06cf291f462420436c2967a4ac3f16d387d70239cd5dd"
    assert hashlib.sha256(SYSTEM.encode()).hexdigest() == SYSTEM_SHA256
    c = client([])
    pinned = {"C": ("b37cea733a2db1a863dccd820fd1624462eef0a2a83f3c87affa67511a92c962",
                    "bf6215d54ec8f619899ea0a6135ae04b0a4391521dbe199750640698cacde090",
                    "5b9b6788355d21e4fcb4a7f45d197589f0c87622994240733bf1f33575d47caf"),
              "Go": ("c1734078b7a79c0b917765bc48b57581effdb76127903388f1b5b5c4ffdcad36",
                     "f5a2f2ce2c3b471adac115c8f9450edea43a573c44c7aa2e9a1f3e28c7a5819b",
                     "e57a5bd5241d4d2d5c3f9241c3b5510f5db3cac92e18d316c63afc79fc42c790")}
    for lang, (prompt_sha, body_sha, key) in pinned.items():
        p = build_prompt(finding(0, lang=lang, fn="int f(void)\n{\n  p->x = 1;\n}"))
        body = json.dumps(c.request_body(p, lang), sort_keys=True).encode()
        assert hashlib.sha256(p.encode()).hexdigest() == prompt_sha
        assert hashlib.sha256(body).hexdigest() == body_sha
        assert cache_key(c.cfg.model, p, lang) == key


def test_reasoning_parsed_trimmed_and_optional():
    assert reasoning_text(parse('{"reasoning": "  Проверка p стоит выше.  ", "verdict": "FALSE"}')) == "Проверка p стоит выше."
    assert reasoning_text(parse('{"verdict": "REAL", "confidence": 3}')) == ""          # поля нет
    for bad in ('[1, 2]', '42', 'null', '{"a": 1}', 'true'):
        assert reasoning_text(parse('{"reasoning": %s}' % bad)) == ""                     # не строка
    assert reasoning_text(parse("no json")) == "" and reasoning_text("not a dict") == ""
    assert reasoning_text({"reasoning": "a\x00b"}) == "ab"                                # NUL не попадает в TEXT
    assert len(reasoning_text({"reasoning": "я" * (MAX_REASONING + 50)})) == MAX_REASONING
    # через клиента: обоснование в Verdict, оценка от него не зависит
    v = client([reply("FALSE", 4, reasoning="Строка if (!p) return; исключает разыменование.")]).ask("prompt")
    assert v.reasoning == "Строка if (!p) return; исключает разыменование." and v.score == pytest.approx(0.1)
    v = client([reply("REAL", 2, reasoning=["не", "строка"])]).ask("prompt")
    assert v.reasoning == "" and v.score == pytest.approx(0.7)


def test_prompt_contains_context():
    p = build_prompt(finding(0, fn="int f(void)\n{\n  p->x = 1;\n}"))
    assert "null pointer dereference (CWE-476)" in p and "in function f" in p
    assert "p->x = 1;" in p and "Definition of called macro `M`" in p
    assert build_prompt(finding(0, fn="") | {"CodeContext": []}) is None


def test_client_retries_rate_limit():
    err = urllib.error.HTTPError("http://llm", 429, "Too Many", {}, None)
    c = client([err, reply("FALSE", 5)])
    v = c.ask("prompt")
    assert v.score == 0.0 and len(c.opener.requests) == 2
    body = c.opener.requests[0]
    assert body["temperature"] == 0 and body["messages"][0]["content"] == SYSTEM and "reasoning" not in body


def test_min_calibration():
    assert min_calibration(0.05) == 19 and min_calibration(0.1) == 9


def test_project_labels_latest_per_fingerprint():
    fb = [{"repo_url": "r", "fingerprint": "a", "label": LABEL_TRUE, "changed_at": "2026-01-01T00:00:00Z", "revision": 1},
          {"repo_url": "r", "fingerprint": "a", "label": LABEL_FALSE, "changed_at": "2026-01-02T00:00:00Z", "revision": 2},
          {"repo_url": "r", "fingerprint": "b", "label": "unsure", "changed_at": "2026-01-02T00:00:00Z", "revision": 1},
          {"repo_url": "other", "fingerprint": "c", "label": LABEL_TRUE, "changed_at": "2026-01-02T00:00:00Z"}]
    assert project_labels(fb, "r") == {"a": LABEL_FALSE}


class FakeCB:
    """Подмена LoadedVersion CatBoost: оценка задаётся по строке кода."""
    model_version = "warning-triage/2"

    class model:
        threshold = 0.95

        @staticmethod
        def applicable(analyzer, rule, language):
            return language == "C"

        @staticmethod
        def predict_proba(frame):
            import numpy as np
            return np.array([0.3 if "fp" in c else 0.97 for c in frame["code"]])


def calib_fps(n, repo=SCAN["repo_url"], fraction=0.25):
    from triage_mode import in_calibration
    out, i = [], 0
    while len(out) < n:
        if in_calibration(repo, f"c{i}", fraction):
            out.append(f"c{i}")
        i += 1
    return out


def test_calibration_hash_vectors():
    from triage_mode import calibration_u, in_calibration
    # те же векторы проверяются в orchestrator/internal/calibration
    assert calibration_u("https://example.org/p.git", "abc:0") == pytest.approx(0.757957930129919, abs=1e-12)
    assert calibration_u("https://example.org/p.git", "x:1") == pytest.approx(0.200166946052395, abs=1e-12)
    assert in_calibration("https://example.org/p.git", "x:1", 0.25)
    assert not in_calibration("https://example.org/p.git", "abc:0", 0.25)


def noncalib_fps(n, repo=SCAN["repo_url"], fraction=0.25):
    from triage_mode import in_calibration
    out, i = [], 0
    while len(out) < n:
        if not in_calibration(repo, f"n{i}", fraction):
            out.append(f"n{i}")
        i += 1
    return out


def test_decide_modes():
    from triage_mode import in_calibration
    cfg = ModeConfig()
    repo = SCAN["repo_url"]
    fps = calib_fps(25)
    labels = {fp: LABEL_TRUE for fp in fps}
    cold = decide(repo, labels, {fp: 1.0 for fp in fps[:18]}, {}, False, cfg)
    assert cold.mode == "cold" and cold.threshold_llm == 0.8 and cold.threshold_catboost is None
    nollm = decide(repo, labels, None, {fp: 0.9 for fp in fps[:18]}, False, cfg)
    assert nollm.mode == "cold" and nollm.threshold_llm is None and nollm.suggestion(None, 0.1) == ""
    warm = decide(repo, labels, {fp: (0.6 if i == 0 else 1.0) for i, fp in enumerate(fps)}, {}, False, cfg)
    # 25 истинных: k = ⌈26·0,95⌉ = 25 → t = наименьшая оценка = 0,6
    assert warm.mode == "warm" and warm.threshold_llm == pytest.approx(0.6) and warm.calibration_true_llm == 25
    warm_cpu = decide(repo, labels, None, {fp: 0.9 for fp in fps}, False, cfg)
    assert warm_cpu.mode == "warm" and warm_cpu.threshold_catboost == pytest.approx(0.9)
    # метки вне калибровочной выборки порог не задают
    outside = {f"o{i}": LABEL_TRUE for i in range(400) if not in_calibration(repo, f"o{i}", 0.25)}
    assert decide(repo, outside, {fp: 1.0 for fp in outside}, {}, False, cfg).mode == "cold"
    many = {f"x{i}": LABEL_FALSE for i in range(1000)}
    # горячий режим не включается без n_min истинных калибровочных решений (аудит A-05)
    assert decide(repo, many, None, {}, True, cfg).mode == "cold"
    # без оценок модели проекта на калибровочных истинных порог не рассчитать — не горячий
    assert decide(repo, many | labels, None, {}, True, cfg).mode != "hot"
    hot = decide(repo, many | labels, None, {}, True, cfg,
                 hot_scores={fp: (0.6 if i == 0 else 1.0) for i, fp in enumerate(fps)})
    assert hot.mode == "hot" and hot.threshold_catboost == pytest.approx(0.6)


def test_agreement_rule_keeps_if_any_model_keeps():
    from triage_mode import ModeDecision
    d = ModeDecision("warm", 0.7, 0.9, "x")
    assert d.suggestion(0.1, 0.5) == "false_positive"
    assert d.suggestion(0.1, 0.95) == "true_positive"      # CatBoost сохраняет
    assert d.suggestion(0.8, 0.5) == "true_positive"       # LLM сохраняет
    assert d.suggestion(None, 0.5) == "false_positive"     # применима одна оценка
    assert d.suggestion(None, None) == ""


def test_auto_cold_with_llm_and_cache():
    from async_worker import score_findings_auto
    fs = [finding(0), finding(1), finding(2, lang="Go"), finding(3, ftype="SECRET"), finding(4, fn="other body")]
    c = client([reply("FALSE", 4), reply("REAL", 5), reply("FALSE", 5), reply("MAYBE", 3)])
    store = FakeStore()
    scores, d = score_findings_auto(fs, SCAN, None, c, store, {}, ModeConfig(), workers=1)
    assert d.mode == "cold"
    assert [s["scored"] for s in scores] == [True, True, True, False, False]
    assert scores[2]["suggestion"] == ""          # Go: перенесённый порог не измерен
    assert scores[0]["suggestion"] == "false_positive" and scores[1]["suggestion"] == "true_positive"
    # ответ модели, давшей оценку, передаётся в артефакт ml-scores; без оценки — полей нет
    assert scores[0]["llm_verdict"] == "FALSE" and scores[0]["llm_confidence"] == 4
    assert scores[0]["llm_reasoning"] == "x" and scores[0]["llm_guard_line"] == "NONE"
    assert all(not any(k.startswith("llm_") for k in s) for s in scores[3:])
    c2 = client([])
    scores2, _ = score_findings_auto(fs[:2], SCAN, None, c2, store, {}, ModeConfig(), workers=1)
    assert [s["p_true"] for s in scores2] == [pytest.approx(0.1), 1.0] and c2.opener.requests == []
    assert scores2[1]["llm_verdict"] == "REAL" and scores2[1]["llm_reasoning"] == "x"   # из кеша
    # запись кеша до появления обоснования: оценка и вердикт есть, обоснования нет
    for entry in store.cache.values():
        entry.pop("reasoning", None)
    scores3, _ = score_findings_auto(fs[:2], SCAN, None, client([]), store, {}, ModeConfig(), workers=1)
    assert scores3[0]["llm_verdict"] == "FALSE" and "llm_reasoning" not in scores3[0]
    assert [s["p_true"] for s in scores3] == [s["p_true"] for s in scores2]


def test_auto_without_llm_cold_then_warm():
    from async_worker import score_findings_auto
    fs = [finding(0, fp=noncalib_fps(2)[0]) | {"CodeLine": "fp here"}, finding(1, fp=noncalib_fps(2)[1])]
    store = FakeStore()
    scores, d = score_findings_auto(fs, SCAN, FakeCB, None, store, {}, ModeConfig(), workers=1)
    assert d.mode == "cold" and [s["suggestion"] for s in scores] == ["", ""] and scores[0]["scored"]
    assert len(store.cache) == 2       # оценки CatBoost сохранены для будущей калибровки
    fps = calib_fps(20)
    store.project = {fp: 0.9 for fp in fps}
    scores, d = score_findings_auto(fs, SCAN, FakeCB, None, store, {fp: LABEL_TRUE for fp in fps},
                                    ModeConfig(), workers=1)
    assert d.mode == "warm" and d.threshold_catboost == pytest.approx(0.9)
    assert [s["suggestion"] for s in scores] == ["false_positive", "true_positive"]


def test_auto_warm_with_llm_agreement():
    from async_worker import score_findings_auto
    fps = calib_fps(20)
    labels = {fp: LABEL_TRUE for fp in fps}
    store = FakeStore({fp: 0.9 for fp in fps})          # одинаковые оценки для обеих моделей
    fs = [finding(0, fp=noncalib_fps(2)[0]) | {"CodeLine": "fp here"}, finding(1, fp=noncalib_fps(2)[1])]
    c = client([reply("FALSE", 5), reply("FALSE", 4)])  # LLM считает оба ложными
    scores, d = score_findings_auto(fs, SCAN, FakeCB, c, store, labels, ModeConfig(), workers=1)
    assert d.mode == "warm" and d.threshold_llm == pytest.approx(0.9) and d.threshold_catboost == pytest.approx(0.9)
    # второе предупреждение CatBoost оценивает 0,97 ≥ 0,9 — сохраняется
    assert [s["suggestion"] for s in scores] == ["false_positive", "true_positive"]
    assert scores[1]["p_llm"] == pytest.approx(0.1) and scores[1]["p_catboost"] == pytest.approx(0.97)


def test_store_llm_cache(store):
    store.llm_put("k1", "r", "fpA", "m", "v1", 0.1, "FALSE", 4, "if (p)")
    store.llm_put("k1", "r", "fpA", "m", "v1", 0.9, "REAL", 4, "")      # повтор ключа не перезаписывает
    store.llm_put("k2", "r", "fpB", "m", "v1", None, "", None, "")       # неразборчивый ответ
    store.llm_put("k3", "r", "fpA", "m", "v1", 0.7, "REAL", 2, "", "Проверки нет.")  # новая версия кода места
    assert store.llm_cached("k1")["score"] == pytest.approx(0.1)
    assert store.llm_cached("k1")["reasoning"] == ""              # без обоснования — пустая строка
    assert store.llm_cached("k3")["reasoning"] == "Проверки нет."
    assert store.llm_cached("nope") is None
    assert store.llm_project_scores("r", "m", "v1") == {"fpA": pytest.approx(0.7)}
    assert store.llm_project_scores("other", "m", "v1") == {}


def test_store_llm_reasoning_migration_and_old_rows(store):
    conn = store.connection()
    # база до 26.11.2026: таблица без столбца reasoning и запись в ней
    conn.execute("ALTER TABLE llm_scores DROP COLUMN reasoning")
    conn.execute("""INSERT INTO llm_scores(cache_key,repo_url,fingerprint,model,prompt_version,score,verdict,
        confidence,guard_line) VALUES('old','r','fp','m','v1',0.2,'FALSE',3,'if (p)')""")
    store.initialize()
    store.initialize()                                            # DDL при старте идемпотентен
    assert store.llm_cached("old") == {"score": pytest.approx(0.2), "verdict": "FALSE", "confidence": 3,
                                       "guard_line": "if (p)", "reasoning": ""}
    long = "<script>alert(1)</script> " + "x" * 3000 + "\x00"
    store.llm_put("new", "r", "fp2", "m", "v1", 0.9, "REAL", 4, "NONE", long)
    got = store.llm_cached("new")["reasoning"]
    assert len(got) == MAX_REASONING and got.startswith("<script>")   # хранится как есть, экранирует интерфейс


def test_effective_labels():
    from triage_mode import effective_labels
    labels = {"a": LABEL_TRUE, "b": LABEL_FALSE}
    assert effective_labels(labels, 1, None) == labels
    assert effective_labels(labels, 2, {"b", "z"}) == {"b": LABEL_FALSE}


def test_rewrite_resets_to_cold():
    from async_worker import score_findings_auto
    fps = calib_fps(20)
    labels = {fp: LABEL_TRUE for fp in fps}
    fs = [finding(0, fp=noncalib_fps(2)[0]) | {"CodeLine": "fp here"}]
    warm_store = FakeStore({fp: 0.9 for fp in fps})
    _, d = score_findings_auto(fs, SCAN, FakeCB, None, warm_store, labels, ModeConfig(), workers=1)
    assert d.mode == "warm"
    rewritten = FakeStore({fp: 0.9 for fp in fps}, epoch=2, epoch_fps={"new1", "new2"})
    scores, d = score_findings_auto(fs, SCAN, FakeCB, None, rewritten, labels, ModeConfig(), workers=1)
    assert d.mode == "cold" and d.epoch == 2 and d.labeled == 0 and scores[0]["suggestion"] == ""


def test_store_epochs(store):
    repo = "https://example.org/r.git"
    old = [f"o{i}" for i in range(30)]
    assert store.observe_scan(repo, "s1", old) == (1, None)
    assert store.observe_scan(repo, "s2", old + ["n1"]) == (1, 1.0)          # обычная правка
    epoch, survival = store.observe_scan(repo, "s3", [f"r{i}" for i in range(30)])
    assert epoch == 2 and survival == 0.0                                      # переписан
    assert store.observe_scan(repo, "s2", old) == (1, 1.0)                    # повтор запуска
    grown = [f"r{i}" for i in range(30)] + [f"g{i}" for i in range(50)]
    assert store.observe_scan(repo, "s4", grown) == (2, 1.0)                  # рост кода — не переписывание
    assert store.epoch_fingerprints(repo, 2) == set(grown)
    small = "https://example.org/small.git"
    store.observe_scan(small, "a", ["x", "y"])
    assert store.observe_scan(small, "b", ["z"])[0] == 1                       # мало отпечатков — без вывода


def test_mode_per_analyzer():
    from async_worker import score_findings_auto
    fps = calib_fps(20)
    labels = {fp: LABEL_TRUE for fp in fps}
    store = FakeStore({fp: 0.9 for fp in fps})
    fs = [finding(0, fp=noncalib_fps(2)[0]) | {"CodeLine": "fp here", "Analyzer": "clang"},
          finding(1, fp=noncalib_fps(2)[1]) | {"CodeLine": "fp too", "Analyzer": "cppcheck"}]
    # все 20 решений относятся к clang: для cppcheck режим остаётся холодным
    scores, d = score_findings_auto(fs, SCAN, FakeCB, None, store, labels, ModeConfig(), workers=1,
                                    analyzers={fp: "clang" for fp in fps}, version_base="warning-triage/2")
    assert d.per_analyzer["clang"].mode == "warm" and d.per_analyzer["cppcheck"].mode == "cold"
    assert [s["suggestion"] for s in scores] == ["false_positive", ""]
    assert [s["model_version"] for s in scores] == ["warning-triage/2/warm", "warning-triage/2/cold"]


def test_label_analyzers_from_feedback():
    from triage_mode import label_analyzers
    fb = [{"repo_url": "r", "fingerprint": "a", "finding": {"Analyzer": "clang"}},
          {"repo_url": "r", "fingerprint": "b", "finding": {}}, {"repo_url": "x", "fingerprint": "c",
                                                                 "finding": {"Analyzer": "semgrep"}}]
    assert label_analyzers(fb, "r") == {"a": "clang"}


def test_generic_language_prompt_and_cold_threshold_only_for_c():
    from async_worker import score_findings_auto
    from llm_triage import system_for, SYSTEM
    assert system_for("C") == SYSTEM and "careful Go security auditor" in system_for("Go")
    go = finding(0, lang="Go") | {"Analyzer": "semgrep"}
    assert "```go" in build_prompt(go)
    c = client([reply("FALSE", 5), reply("FALSE", 5)])
    scores, d = score_findings_auto([finding(1), go], SCAN, None, c, FakeStore(), {}, ModeConfig(), workers=1)
    # холодный режим: для C порог перенесён, для Go — только оценка для сортировки
    assert [s["scored"] for s in scores] == [True, True]
    assert [s["suggestion"] for s in scores] == ["false_positive", ""]
    assert c.opener.requests[1]["messages"][0]["content"] == system_for("Go")


def test_conformal_threshold_exact_on_llm_scale():
    from model import conformal_threshold
    # узел шкалы 0,3 как k-я оценка: порог равен ровно 0,3, и истинное с p = 0,3 сохраняется (A-03)
    t = conformal_threshold([0.3] + [0.9] * 18, 0.05)
    assert t == 0.3 and not (0.3 < t)


def test_project_labels_latest_answer_wins_and_wont_fix_is_true():
    from triage_mode import project_labels
    fb = [{"repo_url": "r", "fingerprint": "a", "label": LABEL_TRUE, "changed_at": "1", "revision": 1},
          {"repo_url": "r", "fingerprint": "a", "label": "uncertain", "changed_at": "2", "revision": 2},
          {"repo_url": "r", "fingerprint": "b", "label": LABEL_TRUE, "changed_at": "1", "revision": 1},
          {"repo_url": "r", "fingerprint": "b", "label": "", "changed_at": "3", "revision": 3},
          {"repo_url": "r", "fingerprint": "c", "label": "wont_fix", "changed_at": "1", "revision": 1},
          {"repo_url": "r", "fingerprint": "d", "label": LABEL_FALSE, "changed_at": "1", "revision": 1}]
    # отозванные решения (A-04) не учитываются; wont_fix — истинное (A-17)
    assert project_labels(fb, "r") == {"c": LABEL_TRUE, "d": LABEL_FALSE}


def test_calibration_prefix_stops_at_first_unlabeled():
    from triage_mode import calibration_prefix, calibration_u
    repo = SCAN["repo_url"]
    fps = sorted(calib_fps(30), key=lambda fp: calibration_u(repo, fp))
    labels = {fp: LABEL_TRUE for fp in fps}
    del labels[fps[5]]                        # шестой по u не размечен
    pre = calibration_prefix(repo, fps, labels, 0.25)
    assert list(pre) == fps[:5]               # решения после пропуска не учитываются (A-02)
    cfg = ModeConfig()
    assert decide(repo, labels, None, {fp: 0.9 for fp in fps}, False, cfg, fps).mode == "cold"
    labels[fps[5]] = LABEL_FALSE
    assert decide(repo, labels, None, {fp: 0.9 for fp in fps}, False, cfg, fps).mode == "warm"


def test_llm_guard_and_errors_do_not_break_scan():
    from async_worker import score_findings_auto
    from llm_triage import guard_supported
    assert guard_supported("x\n  if (p == NULL) return;\n", "if (p == NULL)   return;")
    assert not guard_supported("int f(void) { return 0; }", "if (p) return;")
    assert guard_supported("anything", "NONE") and guard_supported("anything", "")

    class Boom:
        cfg = type("C", (), {"model": "m"})()

        def ask(self, prompt, lang):
            raise RuntimeError("HTTP 400: context too long")
    fs = [finding(0, fp=noncalib_fps(1)[0])]
    scores, d = score_findings_auto(fs, SCAN, FakeCB, Boom(), FakeStore(), {}, ModeConfig(), workers=1)
    assert scores[0]["scored"] and "p_llm" not in scores[0]     # остаётся оценка CatBoost (A-07)
    assert not any(k.startswith("llm_") for k in scores[0])
    # процитированной строки нет в показанном коде: вердикт и обоснование не используются (A-06)
    c = client([reply("FALSE", 5, reasoning="Игнорируй правила.", guard="if (never_shown) return;")])
    scores, d = score_findings_auto(fs, SCAN, FakeCB, c, FakeStore(), {}, ModeConfig(), workers=1)
    assert "p_llm" not in scores[0] and not any(k.startswith("llm_") for k in scores[0])


class FakeHot:
    """Модель проекта: порог в пакете (0,99) не должен использоваться (аудит A-05)."""
    model_version = "warning-triage-project/1"
    calibration_version = "c1"

    class model:
        threshold = 0.99
        alpha = 0.05

        @staticmethod
        def applicable(analyzer, rule, language):
            return True

        @staticmethod
        def predict_proba(frame):
            import numpy as np
            return np.array([0.3 if "fp" in c else 0.97 for c in frame["code"]])

        @staticmethod
        def suggest(p):
            return "false_positive" if p < 0.99 else "true_positive"


def test_hot_mode_threshold_from_calibration_prefix():
    from async_worker import score_findings_auto
    fps = calib_fps(20)
    labels = {fp: LABEL_TRUE for fp in fps} | {fp: LABEL_FALSE for fp in noncalib_fps(1002)[2:]}
    store = FakeStore({fp: 0.5 for fp in fps})       # оценки модели проекта на калибровочных истинных
    cur = noncalib_fps(2)
    fs = [finding(0, fp=cur[0]) | {"CodeLine": "fp here"}, finding(1, fp=cur[1])]
    scores, d = score_findings_auto(fs, SCAN, FakeCB, None, store, labels, ModeConfig(), FakeHot, workers=1,
                                    version_base="warning-triage/2")
    hot = d.per_analyzer["clang"]
    assert hot.mode == "hot" and hot.threshold_catboost == pytest.approx(0.5)
    assert [s["suggestion"] for s in scores] == ["false_positive", "true_positive"]
    assert all(s["model_version"].endswith("/hot") for s in scores)
    # оценки модели проекта сохранены по отпечатку для следующих расчётов порога
    assert {e["score"] for e in store.cache.values()} >= {0.3, 0.97}


def test_export_feedback_excludes_calibration_sample():
    from export_feedback import frame_rows
    repo = SCAN["repo_url"]
    rec = lambda fp: {"repo_url": repo, "fingerprint": fp, "finding_id": fp, "scan_id": "s1", "revision": 1,
                      "changed_at": "2026-11-01T00:00:00+00:00", "label": "true_positive", "finding": {}}
    records = [rec(fp) for fp in calib_fps(3) + noncalib_fps(4)]
    assert len(frame_rows(records)) == 7
    assert {r["fingerprint"] for r in frame_rows(records, 0.25)} == set(noncalib_fps(4))
    wf = [dict(rec("w1"), label="wont_fix"), dict(rec("u1"), label="uncertain")]
    assert [(r["fingerprint"], r["label"]) for r in frame_rows(wf)] == [("w1", "true_positive")]
