"""Показатели п. 8.4 ГОСТ Р 71207-2024 (формулы 10.4 и 10.5) для анализатора
на тестах Juliet (группа тестов 10.2 а, б).

Доля ложных (10.4) = FPW / TW по профильным предупреждениям. Предупреждения
в функциях bad*, стоящие не на строке дефекта, без полной ручной разметки
(10.6) не классифицированы — поэтому даётся интервал: нижняя граница
(все они истинные) и верхняя (все ложные).
Доля пропусков (10.5) = FN / TB, TB — строки дефектов из manifest.xml в
проанализированных файлах; дефект найден, если на нём (или в его функции —
для классов с --match function) есть истинное предупреждение.

usage: python3 gost84.py <juliet_root> <каталог build_dataset.sh>
"""
import csv, glob, os, re, sys
import xml.etree.ElementTree as ET

import label as L

# Отбор профильных предупреждений и правило совпадения — как в build_dataset.sh
SPEC = {
    'CWE121_Stack_Based_Buffer_Overflow': ('line', [('alpha.unix.cstring.OutOfBounds', None), ('alpha.security.ArrayBoundV2', None)]),
    'CWE122_Heap_Based_Buffer_Overflow': ('line', [('alpha.unix.cstring.OutOfBounds', None), ('alpha.security.ArrayBoundV2', None)]),
    'CWE476_NULL_Pointer_Dereference': ('function', [('core.NullDereference', 'null.pointer')]),
    'CWE457_Use_of_Uninitialized_Variable': ('function', [('core.CallAndMessage', 'uninitialized'), ('core.UndefinedBinaryOperatorResult', 'garbage'),
                                                          ('core.uninitialized.Assign', None), ('core.uninitialized.Branch', None),
                                                          ('core.uninitialized.ArraySubscript', None), ('core.NullDereference', 'undefined.pointer')]),
    'CWE401_Memory_Leak': ('function', [('unix.Malloc', 'leak')]),
    'CWE415_Double_Free': ('function', [('unix.Malloc', 'released.memory'), ('unix.Malloc', 'after.it.is.freed')]),
    'CWE416_Use_After_Free': ('function', [('unix.Malloc', 'after.it.is.freed')]),
}


def main(J, D):
    flaws = {}
    for f in ET.parse(os.path.join(J, 'manifest.xml')).getroot().iter('file'):
        ls = [int(x.get('line')) for x in f.iter('flaw')]
        if ls:
            flaws[f.get('path')] = ls
    print('CWE     | известных ошибок TB | найдено | пропусков, % | профильных TW | истинных | ложных | без метки | ложных, % (нижн.–верхн.)')
    tot = dict(TB=0, found=0, TW=0, TP=0, FP=0, UN=0)
    for cwe, (mode, sel) in SPEC.items():
        files = {os.path.basename(p): p for p in glob.glob(os.path.join(J, 'testcases', cwe, '**', '*.c'), recursive=True) if 'w32' not in p}
        known = {(b, ln) for b in files for ln in flaws.get(b, [])}
        rows = [r for r in csv.DictReader(open(os.path.join(D, cwe + '.csv')))
                if any(r['rule'] == rule and (rx is None or re.search(rx, r['message'])) for rule, rx in sel)]
        tp = [r for r in rows if r['label'] == 'true_positive']
        fp = sum(r['label'] == 'false_positive' for r in rows)
        un = sum(not r['label'] for r in rows)
        found = set()
        for r in tp:
            b = os.path.basename(r['file'])
            if mode == 'line':
                found.add((b, int(r['line'])))
            else:
                found |= {(b, ln) for ln in flaws.get(b, []) if L.enclosing(files[b], ln) == r['function']}
        found &= known
        tw = len(rows)
        print(f"{cwe[:6]:7s} | {len(known):19d} | {len(found):7d} | {100 * (len(known) - len(found)) / len(known):12.1f} | "
              f"{tw:13d} | {len(tp):8d} | {fp:6d} | {un:9d} | {100 * fp / tw:.1f}–{100 * (fp + un) / tw:.1f}")
        for k, v in dict(TB=len(known), found=len(found), TW=tw, TP=len(tp), FP=fp, UN=un).items():
            tot[k] += v
    print(f"ИТОГО   | {tot['TB']:19d} | {tot['found']:7d} | {100 * (tot['TB'] - tot['found']) / tot['TB']:12.1f} | "
          f"{tot['TW']:13d} | {tot['TP']:8d} | {tot['FP']:6d} | {tot['UN']:9d} | "
          f"{100 * tot['FP'] / tot['TW']:.1f}–{100 * (tot['FP'] + tot['UN']) / tot['TW']:.1f}")


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
