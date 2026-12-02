#!/usr/bin/env bash
# Прогон Clang Static Analyzer по одному CWE из Juliet C/C++ 1.3, SARIF на файл.
# usage: run_clang.sh <juliet_root> <CWE-каталог> <out_dir> [доп. флаги clang]
# пример: run_clang.sh ~/juliet CWE476_NULL_Pointer_Dereference out/cwe476
# Файлы *w32* (только Windows) пропускаются. Параллельность — JOBS (по умолчанию 2).
set -euo pipefail
J="$1"; CWE="$2"; OUT="$(mkdir -p "$3" && cd "$3" && pwd)"; shift 3
EXTRA="$*"
cd "$J/testcases/$CWE"
clang --version | head -1 > "$OUT/clang-version.txt"
find . -name '*.c' | grep -v w32 | sort | \
  xargs -P "${JOBS:-2}" -I{} sh -c \
  'b=$(basename {} .c); clang --analyze -I"'"$J"'/testcasesupport" '"$EXTRA"' -Xanalyzer -analyzer-output=sarif -o "'"$OUT"'/$b.sarif" {} 2>/dev/null || true'
echo "SARIF: $(ls "$OUT"/*.sarif | wc -l) файлов в $OUT"
