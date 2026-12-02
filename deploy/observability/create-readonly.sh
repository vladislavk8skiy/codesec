#!/usr/bin/env bash
# Создаёт (или обновляет) роль grafana_ro во всех восьми БД сервисов для профиля observability.
#
# Запуск вручную из корня репозитория после того, как сервисы модуля хотя бы раз
# запустились и создали свои таблицы (bash scripts/stack.sh up -d):
#   bash deploy/observability/create-readonly.sh
#
# Что делает в каждой БД (через scripts/stack.sh exec -T <db> psql под владельцем БД):
#  - роль grafana_ro: LOGIN без прочих атрибутов, CONNECTION LIMIT 4,
#    default_transaction_read_only=on, statement_timeout=5s, lock_timeout=1s;
#  - GRANT SELECT только на перечисленные ниже столбцы (без payload, lock_token,
#    event_key, request): прочие таблицы и столбцы роли недоступны;
#  - повторный запуск идемпотентен: сначала снимает прежние права роли на таблицы.
# Пароль хранится в .local/compose.env (GRAFANA_RO_PASSWORD); если его нет, создаётся.
# В PostgreSQL передаётся только SCRAM-SHA-256-верификатор и только через stdin psql:
# пароль не попадает в аргументы процессов и в журналы сервера.
# Сервисы модуля и их роли-владельцы не изменяются.
set -euo pipefail
cd "$(dirname "$0")/../.."

ENV_FILE=.local/compose.env
python3 scripts/configure.py >/dev/null

if ! grep -q '^GRAFANA_RO_PASSWORD=' "$ENV_FILE"; then
  (umask 077; printf 'GRAFANA_RO_PASSWORD=%s\n' "$(python3 -c 'import secrets; print(secrets.token_hex(24))')" >>"$ENV_FILE")
  echo "Создан GRAFANA_RO_PASSWORD в $ENV_FILE"
fi

verifier=$(python3 - "$ENV_FILE" <<'PY'
import base64, hashlib, hmac, os, re, sys
value = None
for line in open(sys.argv[1]).read().splitlines():
    if line.startswith('GRAFANA_RO_PASSWORD='):
        value = line.split('=', 1)[1]
if not value or not re.fullmatch(r'[A-Za-z0-9_-]{16,}', value):
    sys.exit('GRAFANA_RO_PASSWORD: нужно не менее 16 символов [A-Za-z0-9_-]')
salt, iterations = os.urandom(16), 4096
salted = hashlib.pbkdf2_hmac('sha256', value.encode(), salt, iterations)
client_key = hmac.new(salted, b'Client Key', hashlib.sha256).digest()
server_key = hmac.new(salted, b'Server Key', hashlib.sha256).digest()
b64 = lambda raw: base64.b64encode(raw).decode()
print(f'SCRAM-SHA-256${iterations}:{b64(salt)}${b64(hashlib.sha256(client_key).digest())}:{b64(server_key)}')
PY
)

# Столбцы, доступные роли. Имена сверены с DDL:
# orchestrator/internal/durable/store.go, ml-service/async_store.py,
# orchestrator/internal/analysis/coordinator.go, orchestrator/internal/db/migrations/0001_init.sql.
INBOX="('event_inbox','id,topic,state,attempts,available_at,locked_until,error,received_at,processed_at')"
OUTBOX="('event_outbox','id,topic,created_at,published_at')"
GO_QUARANTINE="('event_rejections','topic,partition_id,offset_id,error,received_at')"
PY_QUARANTINE="('ml_rejected_messages','topic,partition_id,message_offset,error,received_at')"
COORDINATOR="('analysis_runs','id,state,created_at,finished_at'),('analysis_tasks','scan_id,analyzer,deadline_at,result')"
EXPERT="('scans','id,status,started_at,finished_at')"

# compose-сервис БД | имя БД = роль-владелец | список (таблица, столбцы)
TARGETS=(
  "integration-db|integration|$INBOX,$OUTBOX,$GO_QUARANTINE"
  "coordinator-db|coordinator|$INBOX,$OUTBOX,$GO_QUARANTINE,$COORDINATOR"
  "clang-db|clang|$INBOX,$OUTBOX,$GO_QUARANTINE"
  "semgrep-db|semgrep|$INBOX,$OUTBOX,$GO_QUARANTINE"
  "gitleaks-db|gitleaks|$INBOX,$OUTBOX,$GO_QUARANTINE"
  "expert-db|expert|$INBOX,$OUTBOX,$GO_QUARANTINE,$EXPERT"
  "model-registry-db|model_registry|$INBOX,$OUTBOX,$GO_QUARANTINE"
  "ml-inference-db|ml_inference|$INBOX,$OUTBOX,$PY_QUARANTINE"
)

status=0
for entry in "${TARGETS[@]}"; do
  IFS='|' read -r service db grants <<<"$entry"
  if ! output=$(bash scripts/stack.sh exec -T "$service" psql -X -q -At -v ON_ERROR_STOP=1 -U "$db" -d "$db" <<SQL
\\set verifier '$verifier'
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'grafana_ro') THEN CREATE ROLE grafana_ro; END IF;
END \$\$;
ALTER ROLE grafana_ro WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 4 PASSWORD :'verifier';
ALTER ROLE grafana_ro SET default_transaction_read_only = on;
ALTER ROLE grafana_ro SET statement_timeout = '5s';
ALTER ROLE grafana_ro SET lock_timeout = '1s';
ALTER ROLE grafana_ro SET idle_in_transaction_session_timeout = '10s';
GRANT CONNECT ON DATABASE "$db" TO grafana_ro;
GRANT USAGE ON SCHEMA public TO grafana_ro;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM grafana_ro;
DO \$\$
DECLARE g record;
BEGIN
  FOR g IN SELECT * FROM (VALUES $grants) AS v(tbl, cols) LOOP
    IF to_regclass(format('public.%I', g.tbl)) IS NOT NULL THEN
      EXECUTE format('GRANT SELECT (%s) ON public.%I TO grafana_ro',
        (SELECT string_agg(format('%I', c), ', ') FROM unnest(string_to_array(g.cols, ',')) AS c), g.tbl);
    END IF;
  END LOOP;
END \$\$;
SELECT 'MISSING:' || coalesce(string_agg(tbl, ','), '')
  FROM (VALUES $grants) AS v(tbl, cols) WHERE to_regclass(format('public.%I', tbl)) IS NULL;
SQL
  ); then
    echo "$service: ошибка (контейнер БД запущен? схема совпадает с ожидаемой?)" >&2
    status=1
    continue
  fi
  missing=$(sed -n 's/^MISSING://p' <<<"$output")
  if [[ -n "$missing" ]]; then
    echo "$service: роль обновлена, таблиц ещё нет: $missing — запустите сервис и повторите" >&2
    [[ $status -eq 0 ]] && status=2
  else
    echo "$service: grafana_ro готова"
  fi
done
exit $status
