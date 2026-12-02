#!/usr/bin/env bash
# Сборка набора размеченных предупреждений Clang Static Analyzer на Juliet
# C/C++ 1.3 (ошибки памяти и переполнения буфера).
# usage: build_dataset.sh <juliet_root> <out_dir>
# Результат: <out_dir>/dataset.csv и SARIF по каждому CWE в <out_dir>/sarif/.
set -euo pipefail
J="$(cd "$1" && pwd)"; OUT="$(mkdir -p "$2" && cd "$2" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
OVERFLOW="-Xclang -analyzer-checker=alpha.security.taint.TaintPropagation,alpha.security.ArrayBoundV2,alpha.unix.cstring.OutOfBounds,security.insecureAPI.strcpy"

# CWE | доп. проверки clang | отбор профильных предупреждений и правило совпадения
SPEC=(
  "CWE121_Stack_Based_Buffer_Overflow|$OVERFLOW|--select alpha.unix.cstring.OutOfBounds --select alpha.security.ArrayBoundV2 --match line"
  "CWE122_Heap_Based_Buffer_Overflow|$OVERFLOW|--select alpha.unix.cstring.OutOfBounds --select alpha.security.ArrayBoundV2 --match line"
  "CWE476_NULL_Pointer_Dereference||--select core.NullDereference~null.pointer --match function"
  "CWE457_Use_of_Uninitialized_Variable||--select core.CallAndMessage~uninitialized --select core.UndefinedBinaryOperatorResult~garbage --select core.uninitialized.Assign --select core.uninitialized.Branch --select core.uninitialized.ArraySubscript --select core.NullDereference~undefined.pointer --match function"
  "CWE401_Memory_Leak||--select unix.Malloc~leak --match function"
  "CWE415_Double_Free||--select unix.Malloc~released.memory --select unix.Malloc~after.it.is.freed --match function"
  "CWE416_Use_After_Free||--select unix.Malloc~after.it.is.freed --match function"
)

csvs=()
for spec in "${SPEC[@]}"; do
  IFS='|' read -r CWE CHK SEL <<< "$spec"
  echo "== $CWE"
  [ -d "$OUT/sarif/$CWE" ] || "$HERE/run_clang.sh" "$J" "$CWE" "$OUT/sarif/$CWE" $CHK
  # shellcheck disable=SC2086
  python3 "$HERE/label.py" --juliet "$J" --cwe "$CWE" --manifest "$J/manifest.xml" $SEL \
      --out "$OUT/$CWE.csv" "$OUT/sarif/$CWE"/*.sarif | grep -v 'без метки' || true
  csvs+=("$OUT/$CWE.csv")
done

python3 - "$OUT/dataset.csv" "${csvs[@]}" <<'PY'
import csv, sys
out, inputs = sys.argv[1], sys.argv[2:]
rows, header = [], None
for p in inputs:
    with open(p, newline='') as f:
        r = csv.DictReader(f)
        header = header or r.fieldnames
        rows += [x for x in r if x['label'] in ('true_positive', 'false_positive')]
with open(out, 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=header)
    w.writeheader(); w.writerows(rows)
tp = sum(x['label'] == 'true_positive' for x in rows)
print(f'{out}: {len(rows)} предупреждений, истинных {tp}, ложных {len(rows) - tp}')
PY
