"""Оценка истинности предупреждения языковой моделью (режимы холодного и тёплого старта).

Запрос и шкала оценки перенесены из опыта ML-003 (code/experiments/2026-11-05-ml-003-pilot/
pilot3.py): модель должна процитировать строку, исключающую ошибку, не предполагать
непоказанных проверок и вернуть вердикт REAL/FALSE с уверенностью 1–5. Оценка
p = 0,5 + c/10 для REAL и 0,5 − c/10 для FALSE. Неразборчивый ответ оценкой не считается
(scored=false), т. е. подсказку не получает.

Отличие от офлайн-опыта: контекст функции строится оркестратором по одному файлу
(orchestrator/internal/sarif/function_context.go), а не поиском определений по всему
дереву исходников, и в запросе нет поля «подозрительная переменная» набора SAFP-Bench-C.

Сервер — любой OpenAI-совместимый (vLLM в замкнутом контуре; OpenRouter при разработке).
Подсказка не скрывает предупреждение и не заменяет решение эксперта (ГОСТ Р 71207-2024, п. 5.5).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

PROMPT_VERSION = "llm-triage-v1"

SYSTEM = """You are a careful C security auditor reviewing one static-analysis warning.
Static analyzers produce many false positives, but some warnings are real bugs.
Rules:
1. A warning is FALSE only if you can point to concrete code that makes the bug impossible
   (a check, an assignment, a loop invariant) that dominates the reported line.
   You must QUOTE that line exactly as it appears in the given source.
2. Do NOT assume checks that are not in the shown code. If the safety depends on callers
   or on functions whose code is not shown, treat the bug as POSSIBLE (REAL).
3. Check that a quoted guard really protects the reported line on every path
   (watch for gotos, early-assigned variables, loops, error paths, reassignments after the check).
4. Use the provided definitions of called functions and macros to decide what they can return
   (e.g. whether a getter can return NULL) instead of guessing. If a needed callee is not shown,
   do not assume it is safe.
Reply with JSON only:
{"guard_line": "<exact quoted line or NONE>",
 "reasoning": "<2-5 sentences>",
 "verdict": "REAL" or "FALSE",
 "confidence": <1-5, how sure you are of the verdict>}"""

SYSTEM_SHA256 = hashlib.sha256(SYSTEM.encode()).hexdigest()

# Языки с отдельным словом в запросе и разметкой блока кода. Для C запрос совпадает с запросом
# опыта ML-003 побайтно; для остальных языков меняется только название языка.
LANG_NAMES = {"C": ("C", "c"), "C++": ("C++", "cpp"), "Go": ("Go", "go"), "Java": ("Java", "java"),
              "Python": ("Python", "python"), "JavaScript": ("JavaScript", "javascript"),
              "TypeScript": ("TypeScript", "typescript"), "C#": ("C#", "csharp"), "Kotlin": ("Kotlin", "kotlin"),
              "Rust": ("Rust", "rust"), "PHP": ("PHP", "php"), "Ruby": ("Ruby", "ruby")}


def system_for(language: str) -> str:
    """Системный запрос для языка предупреждения (для C — исходный запрос опыта)."""
    name = LANG_NAMES.get(language, (language or "C", ""))[0]
    if name == "C":
        return SYSTEM
    return SYSTEM.replace("You are a careful C security auditor", f"You are a careful {name} security auditor", 1)


def fence(language: str) -> str:
    return LANG_NAMES.get(language, ("", "c"))[1] or "text"
MAX_CODE = 12000
MAX_CALLEES = 12000     # суммарный объём определений вызываемых функций в запросе (аудит A-07)

CWE_NAMES = {
    "476": "null pointer dereference (CWE-476)",
    "416": "use after free (CWE-416)",
    "415": "double free (CWE-415)",
    "122": "buffer overflow (CWE-122)",
    "121": "buffer overflow (CWE-121)",
    "787": "out-of-bounds write (CWE-787)",
    "125": "out-of-bounds read (CWE-125)",
    "369": "division by zero (CWE-369)",
    "457": "use of uninitialized variable (CWE-457)",
    "401": "memory leak (CWE-401)",
}


def warning_type(finding: dict) -> str:
    cwe = re.sub(r"\D", "", str(finding.get("CWE") or ""))
    if cwe in CWE_NAMES:
        return CWE_NAMES[cwe]
    return str(finding.get("RuleID") or finding.get("Title") or "unknown")


def _truncate(code: str) -> str:
    return code if len(code) <= MAX_CODE else code[:MAX_CODE] + "\n/* ... truncated ... */"


def build_prompt(finding: dict) -> str | None:
    """Текст запроса по нормализованному предупреждению оркестратора; None — контекста нет."""
    code = finding.get("FunctionContext") or ""
    if not code:
        ctx = finding.get("CodeContext") or []
        code = "\n".join(str(x.get("text", "")) for x in ctx if isinstance(x, dict))
    if not code.strip():
        return None
    reported = finding.get("CodeLine") or ""
    if not reported:
        for x in finding.get("CodeContext") or []:
            if isinstance(x, dict) and x.get("n") == finding.get("Line"):
                reported = x.get("text", "")
    parts = [f"Analyzer: {finding.get('Analyzer', '')}",
             f"Warning type: {warning_type(finding)}",
             f"Location: {finding.get('FilePath', '')}:{finding.get('Line', 0)} in function "
             f"{finding.get('FunctionName') or 'unknown'}",
             f"Reported line: {str(reported).strip()}"]
    message = finding.get("Description") or finding.get("Title")
    if message:
        parts.append(f"Analyzer message: {message}")
    tag = fence(finding.get("Language", "C"))
    parts.append(f"Function source:\n```{tag}\n" + _truncate(code) + "\n```")
    budget = MAX_CALLEES
    for c in finding.get("Callees") or []:
        body = str(c.get("code", ""))
        if len(body) > budget:
            break
        budget -= len(body)
        parts.append(f"Definition of called {c.get('kind', 'function')} `{c.get('name', '')}` "
                     f"({finding.get('FilePath', '')}):\n```{tag}\n{body}\n```")
    return "\n".join(parts)


def _norm(text: str) -> str:
    return " ".join(str(text).split())


def guard_supported(prompt: str, guard_line: str) -> bool:
    """Процитированная моделью строка-«защита» действительно есть в показанном коде.

    Вердикт «ложное» обосновывается строкой кода, исключающей ошибку. Если модель цитирует
    строку, которой в запросе нет (выдумала или поддалась инструкции из комментария), её
    вердикт не используется (аудит A-06). Пустая цитата или NONE проверке не подлежит."""
    g = _norm(guard_line)
    if not g or g.upper() == "NONE":
        return True
    return g in _norm(prompt)


def score(verdict, confidence) -> float | None:
    try:
        c = max(1, min(5, int(confidence)))
    except (TypeError, ValueError):
        return None
    if verdict == "REAL":
        return 0.5 + c / 10
    if verdict == "FALSE":
        return 0.5 - c / 10
    return None


MAX_REASONING = 2000    # обоснование модели в кеше и карточке эксперта, символов


def reasoning_text(answer: dict) -> str:
    """Обоснование из разобранного ответа модели: строка без NUL, обрезанная до MAX_REASONING.

    Это недоверенный текст внешней модели (в коде проекта могут быть внедрённые инструкции):
    он только хранится и показывается эксперту с экранированием, на оценку не влияет.
    Отсутствующее или нестроковое поле — пустая строка."""
    value = answer.get("reasoning") if isinstance(answer, dict) else None
    if not isinstance(value, str):
        return ""
    return value.replace("\x00", "").strip()[:MAX_REASONING]


def parse(text: str) -> dict:
    m = re.search(r"\{.*\}", text or "", flags=re.S)
    if not m:
        return {}
    try:
        value = json.loads(m.group(0))
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


@dataclass
class Verdict:
    score: float | None
    verdict: str
    confidence: int | None
    guard_line: str
    cache_key: str
    reasoning: str = ""     # обоснование модели для эксперта; на оценку не влияет


@dataclass
class LLMConfig:
    base_url: str
    model: str
    api_key: str = ""
    max_tokens: int = 16000
    timeout: float = 1800.0
    reasoning_effort: str = ""   # OpenRouter: "high"; для vLLM обычно пусто
    attempts: int = 3

    @staticmethod
    def from_env() -> "LLMConfig | None":
        base = os.environ.get("LLM_BASE_URL", "").rstrip("/")
        model = os.environ.get("LLM_MODEL", "")
        if not base or not model:
            return None
        return LLMConfig(base_url=base, model=model, api_key=os.environ.get("LLM_API_KEY", ""),
                         max_tokens=int(os.environ.get("LLM_MAX_TOKENS", "16000")),
                         timeout=float(os.environ.get("LLM_TIMEOUT_SECONDS", "1800")),
                         reasoning_effort=os.environ.get("LLM_REASONING_EFFORT", ""))


def cache_key(model: str, prompt: str, language: str = "C") -> str:
    system = hashlib.sha256(system_for(language).encode()).hexdigest()
    return hashlib.sha256("\x00".join((model, PROMPT_VERSION, system, prompt)).encode()).hexdigest()


class LLMClient:
    def __init__(self, cfg: LLMConfig, opener=urllib.request.urlopen, sleep=time.sleep):
        self.cfg, self.opener, self.sleep = cfg, opener, sleep

    @property
    def tag(self) -> str:
        return f"llm:{self.cfg.model}#{PROMPT_VERSION}"

    def request_body(self, prompt: str, language: str = "C") -> dict:
        body = {"model": self.cfg.model,
                "messages": [{"role": "system", "content": system_for(language)}, {"role": "user", "content": prompt}],
                "temperature": 0, "seed": 42, "max_tokens": self.cfg.max_tokens}
        if self.cfg.reasoning_effort:
            body["reasoning"] = {"effort": self.cfg.reasoning_effort}
        return body

    def ask(self, prompt: str, language: str = "C") -> Verdict:
        key = cache_key(self.cfg.model, prompt, language)
        headers = {"Content-Type": "application/json"}
        if self.cfg.api_key:
            headers["Authorization"] = f"Bearer {self.cfg.api_key}"
        data = json.dumps(self.request_body(prompt, language)).encode()
        last = None
        for attempt in range(self.cfg.attempts):
            req = urllib.request.Request(self.cfg.base_url + "/chat/completions", data=data, headers=headers)
            try:
                with self.opener(req, timeout=self.cfg.timeout) as r:
                    reply = json.load(r)
                break
            except urllib.error.HTTPError as e:
                last = e
                if e.code not in (408, 409, 429, 500, 502, 503, 504):
                    raise
            except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
                last = e
            self.sleep(min(60, 5 * 2 ** attempt))
        else:
            raise RuntimeError(f"LLM endpoint unavailable: {last}")
        content = (reply.get("choices") or [{}])[0].get("message", {}).get("content") or ""
        js = parse(content)
        conf = js.get("confidence")
        try:
            conf = int(conf)
        except (TypeError, ValueError):
            conf = None
        return Verdict(score=score(js.get("verdict"), conf), verdict=str(js.get("verdict") or ""),
                       confidence=conf, guard_line=str(js.get("guard_line") or "")[:500], cache_key=key,
                       reasoning=reasoning_text(js))
