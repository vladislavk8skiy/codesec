#!/usr/bin/env bash
# Сквозная проверка модуля в Docker: сборка, запуск, скан репозитория на C
# (Clang SA, semgrep, gitleaks) с оценкой модели, импорт SARIF, разметка,
# повторный импорт и сравнение.
# Запуск из корня репозитория: ./scripts/smoke.sh
# Если Docker Hub недоступен: REGISTRY=mirror.gcr.io ./scripts/smoke.sh
# Лог пишется в smoke-<время>.log рядом со скриптом.
set -uo pipefail
cd "$(dirname "$0")/.."
LOG="scripts/smoke-$(date +%Y%m%d-%H%M%S).log"
API=${API:-http://localhost:8080}
REPO=${REPO:-https://github.com/antirez/kilo}

step() { printf '\n=== %s\n' "$*"; }
json() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

{
  step "окружение"
  uname -a; docker version --format '{{.Server.Version}} {{.Server.Arch}}'; docker compose version
  echo "REGISTRY=${REGISTRY:-docker.io}"

  step "docker compose up --build"
  # сеть до реестра бывает нестабильной (EOF, TLS timeout) — до 3 попыток
  ok=""
  for attempt in 1 2 3; do
    if docker compose up --build -d; then ok=1; break; fi
    echo "попытка $attempt не удалась, повтор через 10 с"; sleep 10
  done
  [ -n "$ok" ] || {
    echo "СБОРКА НЕ ПРОШЛА"
    echo "Если ошибка в загрузке образов с docker.io — повторить с зеркалом:"
    echo "  REGISTRY=mirror.gcr.io ./scripts/smoke.sh"
    exit 1
  }

  step "ожидание /healthz"
  for i in $(seq 1 60); do
    curl -fs "$API/healthz" && break
    sleep 2
  done
  echo

  step "скан $REPO"
  ID=$(curl -s -XPOST "$API/scans" -d "{\"repo_url\":\"$REPO\"}" | json 'd["scan_id"]')
  for i in $(seq 1 120); do
    S=$(curl -s "$API/scans/$ID"); echo "$S" | grep -qE 'COMPLETED|FAILED' && break; sleep 2
  done
  echo "$S"
  curl -s "$API/scans/$ID/findings" | json 'd["summary"]'
  curl -s "$API/scans/$ID/findings" | json '"\n".join(" ".join(map(str, (f["analyzer"], f["rule_id"], f["file_path"] + ":" + str(f["line"]), f.get("ml_p_true_positive"), f.get("ml_suggestion")))) for f in d["findings"])'

  step "импорт SARIF (Clang Static Analyzer из тестовых данных)"
  R=$(curl -s -XPOST "$API/sarif-imports?repo_url=local-demo" \
      --data-binary @orchestrator/internal/sarif/testdata/clang.sarif)
  echo "$R"
  S1=$(echo "$R" | json 'd["scan_id"]')
  FID=$(curl -s "$API/scans/$S1/findings" | json '[f["id"] for f in d["findings"] if "Null" in f["rule_id"]][0]')

  step "разметка: false_positive для $FID"
  curl -s -XPUT "$API/findings/$FID/label" -d '{"label":"false_positive"}'; echo

  step "повторный импорт и сравнение"
  S2=$(curl -s -XPOST "$API/sarif-imports?repo_url=local-demo" \
      --data-binary @orchestrator/internal/sarif/testdata/clang.sarif | json 'd["scan_id"]')
  curl -s "$API/scans/$S1/diff/$S2" | json '{k: d[k] for k in ("new_count","fixed_count","unchanged_count","hidden_false_positives")}'

  step "интерфейс эксперта"
  for path in "/ui/" "/ui/scans/$ID" "/ui/scans/$S1/diff/$S2" "/ui/findings/$FID"; do
    echo "$path → $(curl -s -o /dev/null -w '%{http_code}' "$API$path")"
  done

  step "логи orchestrator"
  docker compose logs --no-color orchestrator | tail -30
} 2>&1 | tee "$LOG"

echo
echo "Лог: $LOG"
echo "Остановить: docker compose down"
