"""Разметка предупреждений анализаторов по соглашениям Juliet C/C++ 1.3.

Правило разметки (--manifest, рекомендуется):
  * истинное — предупреждение стоит на строке дефекта из manifest.xml
    (<flaw line=...>) того же файла (--match line) или в той же функции,
    что и строка дефекта (--match function, для утечек памяти);
  * ложное — предупреждение внутри функции, в имени которой есть 'good';
  * остальные (в функции 'bad', но не на строке дефекта) — без метки:
    это может быть и ложное, и посторонний настоящий дефект.
Без --manifest (грубое правило): 'bad' в имени функции → истинное. Оно
даёт шум: в Juliet код источника данных одинаков в bad и good, и
предупреждение на нём получает разные метки при одинаковом коде.

Отбор профильных предупреждений целевого CWE: --select 'правило' или
'правило~регулярное_выражение_по_тексту' (можно несколько раз). Метку
получают только отобранные предупреждения; например, для CWE-416 из
unix.Malloc нужны только «Use of memory after it is freed», а не утечки.
--rules r1,r2 — то же без регулярных выражений.

usage: python3 label.py --juliet <root> --cwe <CWE-каталог> [--rules r1,r2]
                        --out warnings.csv <sarif>...
"""
import argparse, collections, csv, glob, json, os, re, sys

FUNC = re.compile(r'^(?:static\s+)?[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\([^;]*$')
KEYWORDS = {'if', 'while', 'for', 'switch', 'return'}
_cache = {}


def functions(path):
    """Начальные строки определений функций (стиль Juliet: '{' на следующей строке)."""
    if path in _cache:
        return _cache[path]
    try:
        lines = open(path, errors='replace').read().split('\n')
    except OSError:
        lines = []
    out = []
    for i, l in enumerate(lines, 1):
        m = FUNC.match(l)
        if not m or l[:1] in (' ', '\t', '#') or m.group(1) in KEYWORDS:
            continue
        j = i
        while j < len(lines) and not lines[j].strip():
            j += 1
        if j < len(lines) and lines[j].strip().startswith('{'):
            out.append((i, m.group(1)))
    _cache[path] = out
    return out


def enclosing(path, line):
    name = None
    for ln, n in functions(path):
        if ln > line:
            break
        name = n
    return name


_lines = {}
COMMENT = re.compile(r'/\*.*?\*/|//.*$')


def code_line(path, line):
    """Строка кода без комментариев (в Juliet комментарии вроде
    'POTENTIAL FLAW' / 'FIX' выдают метку и в признаки попадать не должны)."""
    if not path or line <= 0:
        return ''
    if path not in _lines:
        try:
            _lines[path] = open(path, errors='replace').read().split('\n')
        except OSError:
            _lines[path] = []
    ls = _lines[path]
    if line > len(ls):
        return ''
    return ' '.join(COMMENT.sub(' ', ls[line - 1]).split())


def juliet_label(fn):
    if not fn:
        return ''
    f = fn.lower()
    return 'true_positive' if 'bad' in f else 'false_positive' if 'good' in f else ''


def load_flaws(manifest):
    """{имя файла: {строки дефектов}} из manifest.xml."""
    import xml.etree.ElementTree as ET
    out = {}
    for f in ET.parse(manifest).getroot().iter('file'):
        lines = {int(fl.get('line')) for fl in f.iter('flaw')}
        if lines:
            out[f.get('path')] = lines
    return out


TESTCASE = re.compile(r'_(\d{2})([a-z]?)\.c$')


def testcase(fname):
    """Базовый тест-кейс Juliet: имя файла без номера варианта потока
    управления (_01…_84) и буквы части. Нужен для разбиения train/test:
    варианты одного тест-кейса не должны попадать в обе части."""
    return TESTCASE.sub('', fname)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--juliet', required=True)
    ap.add_argument('--cwe', required=True)
    ap.add_argument('--rules', default='')
    ap.add_argument('--manifest', default='', help='manifest.xml из Juliet')
    ap.add_argument('--match', choices=['line', 'function'], default='line',
                    help='истинное: на строке дефекта (line) или в той же функции, '
                         'что строка дефекта (function — для утечек: Clang сообщает '
                         'об утечке в конце функции, а manifest указывает другую строку)')
    ap.add_argument('--select', action='append', default=[],
                    help="правило или 'правило~регвыр' по тексту предупреждения")
    ap.add_argument('--out', required=True)
    ap.add_argument('sarif', nargs='+')
    a = ap.parse_args()
    root = os.path.join(a.juliet, 'testcases', a.cwe)
    selectors = [(r, None) for r in filter(None, a.rules.split(','))]
    for sel in a.select:
        rule, _, rx = sel.partition('~')
        selectors.append((rule, re.compile(rx) if rx else None))

    def selected(rule, msg):
        if not selectors:
            return True
        return any(rule == r and (rx is None or rx.search(msg)) for r, rx in selectors)

    flaws = load_flaws(a.manifest) if a.manifest else None
    by_name = {os.path.basename(p): p for p in glob.glob(os.path.join(root, '**', '*.c'), recursive=True)}
    stats = collections.Counter()
    with open(a.out, 'w', newline='') as fo:
        w = csv.writer(fo)
        w.writerow(['cwe', 'testcase', 'file', 'line', 'analyzer', 'rule', 'function', 'flow_length',
                    'flow_lines', 'label', 'message', 'code', 'flow_code'])
        for s in a.sarif:
            d = json.load(open(s))
            for run in d['runs']:
                tool = run['tool']['driver']['name']
                for r in run.get('results', []):
                    pl = r['locations'][0]['physicalLocation']
                    base = os.path.basename(pl['artifactLocation']['uri'])
                    path = by_name.get(base)
                    line = pl.get('region', {}).get('startLine', 0)
                    fn = enclosing(path, line) if path else None
                    lab = juliet_label(fn)
                    if flaws is not None and lab == 'true_positive':
                        fl = flaws.get(base, ())
                        if a.match == 'line':
                            on_flaw = line in fl
                        else:
                            on_flaw = fn in {enclosing(path, x) for x in fl}
                        if not on_flaw:
                            lab = ''
                    if not selected(r['ruleId'], r['message']['text']):
                        lab = ''
                    steps = [l['location'] for c in r.get('codeFlows', [])[:1]
                             for t in c['threadFlows'][:1] for l in t['locations']]
                    # Уникальные (файл, строка) шагов пути в порядке появления;
                    # то же правило — в orchestrator/internal/sarif (FlowCode).
                    flow_lines = []
                    for st in steps:
                        pl2 = st.get('physicalLocation', {})
                        ln = pl2.get('region', {}).get('startLine', 0)
                        fb = os.path.basename(pl2.get('artifactLocation', {}).get('uri', '')) or base
                        key = (by_name.get(fb, path), ln)
                        if ln and key not in flow_lines:
                            flow_lines.append(key)
                    flow_code = ' ; '.join(c for c in (code_line(p, ln) for p, ln in flow_lines) if c)
                    w.writerow([a.cwe, testcase(base), os.path.relpath(path, root) if path else base, line,
                                tool, r['ruleId'], fn or '', len(steps), len(flow_lines), lab,
                                r['message']['text'], code_line(path, line), flow_code])
                    stats[(r['ruleId'], lab or 'без метки')] += 1
    for (rule, lab), n in sorted(stats.items(), key=lambda x: -x[1]):
        print(f'{n:6d}  {lab:15s} {rule}')


if __name__ == '__main__':
    sys.exit(main())
