# Профиль observability: Grafana для очередей событий и запусков

Необязательный профиль. Grafana — внешнее средство наблюдения: сервисы модуля её
не вызывают и от неё не зависят. Запуск, остановка или отказ Grafana не меняют
обработку событий. Grafana только читает таблицы очередей и запусков в БД сервисов
под отдельной ролью `grafana_ro`. Prometheus-метрик в модуле нет, поэтому
источником служат сами таблицы `event_inbox`, `event_outbox` и карантина.

Показатели дашборда описывают работу стенда. Это не результаты оценки
эффективности модуля.

## Состав

| Файл | Назначение |
| --- | --- |
| `deploy/observability.compose.yml` | Сервис `grafana` (профиль `observability`), порт `127.0.0.1:3000`, том `grafana-data` |
| `deploy/observability/create-readonly.sh` | Создание/обновление роли `grafana_ro` в восьми БД, выполняется вручную |
| `provisioning/datasources/codesec-postgres.yml` | 8 источников PostgreSQL, uid `codesec-pg-*` |
| `provisioning/dashboards/codesec.yml` | Загрузка дашбордов из файлов, правка через UI запрещена |
| `dashboards/codesec-queues.json` | Дашборд «Модуль мониторинга: очереди событий и запуски» |

Образ — `grafana/grafana:12.4.16`, закреплён digest. Это издание Grafana OSS: с 12.4.0
репозиторий `grafana/grafana-oss` больше не обновляется, а те же OSS-образы
публикуются в `grafana/grafana`.

## Доступ к БД: почему отдельная роль

Выбран вариант с ролью `grafana_ro`. Подключение под владельцами БД с параметром
`default_transaction_read_only` отклонено по двум причинам.

1. У источника PostgreSQL в Grafana нет поля для произвольных параметров
   подключения. Чтобы включить этот параметр, пришлось бы задать
   `ALTER ROLE … SET` владельцу, а это сломало бы запись самого сервиса.
2. `default_transaction_read_only` сессия может переопределить
   (`BEGIN READ WRITE`). К тому же владелец может прочитать `payload`, а в нём
   бывает исходный код проекта. Анонимный зритель Grafana может отправить через
   `/api/ds/query` любой SQL-запрос к любому источнику. Поэтому защищать нужно
   правами на уровне БД, а не набором панелей.

Что делает `create-readonly.sh` в каждой из восьми БД:

- создаёт роль `grafana_ro` с атрибутом `LOGIN`, без прочих прав, с `CONNECTION LIMIT 4`;
- задаёт роли `default_transaction_read_only=on`, `statement_timeout=5s`,
  `lock_timeout=1s` и `idle_in_transaction_session_timeout=10s`;
- выдаёт `GRANT SELECT` только на столбцы, нужные дашборду:

| Таблица | Столбцы | Не выдаётся |
| --- | --- | --- |
| `event_inbox` | `id, topic, state, attempts, available_at, locked_until, error, received_at, processed_at` | `payload`, `lock_token` |
| `event_outbox` | `id, topic, created_at, published_at` | `payload`, `event_key` |
| `event_rejections` (Go) / `ml_rejected_messages` (ML) | `topic, partition_id, offset_id`/`message_offset`, `error, received_at` | `payload` |
| `analysis_runs` (coordinator) | `id, state, created_at, finished_at` | `request` |
| `analysis_tasks` (coordinator) | `scan_id, analyzer, deadline_at, result` | `id` |
| `scans` (expert) | `id, status, started_at, finished_at` | `repo_url, commit_sha, error` и др. |

Остальные таблицы роли недоступны: `findings`, решения эксперта, модели, отчёты.
Столбец `analysis_tasks.result` открыт целиком, потому что без него не проверить
`result IS NULL`. По `coordinator.go` в нём лежит результат анализатора: статус,
ошибка, ссылки на артефакты S3 и параметры запуска, но не исходный код.

Пароль `GRAFANA_RO_PASSWORD` хранится в `.local/compose.env`. Если его там нет,
скрипт создаёт его сам, а `configure.py` сохраняет незнакомые ему ключи. В psql
пароль передаётся только как SCRAM-SHA-256-верификатор через stdin. Роли-владельцы
и сервисы модуля скрипт не меняет.

## Запуск

Команды выполняются из `code/`. Стенд уже должен быть запущен, а таблицы созданы
сервисами.

```sh
bash scripts/stack.sh up -d --no-build          # если стенд ещё не запущен
bash deploy/observability/create-readonly.sh     # один раз; повтор безопасен
bash scripts/stack.sh -f deploy/observability.compose.yml --profile observability up -d grafana
```

`stack.sh` дописывает свои аргументы после фиксированных `-f`, поэтому
дополнительный `-f` работает. Без обёртки команда выглядит так:

```sh
docker compose -p codesec --env-file .local/compose.env -f docker-compose.yml \
  -f deploy/gitlab.compose.yml -f deploy/observability.compose.yml \
  --profile observability up -d grafana
```

Адрес: <http://127.0.0.1:3000>. Дашборд открывается как домашняя страница, а
также лежит в папке «Модуль мониторинга». Grafana слушает только loopback.

Коды завершения `create-readonly.sh`:

- `0` — все БД готовы;
- `2` — каких-то таблиц ещё нет: запустите соответствующий сервис и повторите;
- `1` — ошибка psql: контейнер БД не запущен или схема не совпала.

Сразу после первого запуска стенда может не хватать таблиц. Повтор скрипта
безопасен: он заново выдаёт права и обновляет верификатор пароля.

## Доступ к Grafana

Вход возможен только анонимно с ролью Viewer. Администратора нет
(`disable_initial_admin_creation`), форма входа и Basic-аутентификация API
отключены. Источники и дашборд загружаются из файлов и через UI не меняются.
Внешние обращения отключены: телеметрия, проверка обновлений, лента новостей,
предустановка плагинов.

Этот вариант проще и безопаснее пароля администратора. Слабого пароля по
умолчанию нет, и ничего не нужно хранить. Зритель видит только то, что разрешено
`grafana_ro`.

Чтобы изменить дашборд, правьте `dashboards/codesec-queues.json`. Grafana
перечитывает его каждые 60 секунд.

## Панели

Период дашборда (по умолчанию 24 часа) действует только на графики и на итоговые
статусы запусков. Счётчики очередей, DLQ и карантина показывают текущее состояние.

| Панель | Таблицы и условия |
| --- | --- |
| Очереди по сервисам (таблица, 8 строк) | `event_inbox`: `pending`, отложенные (`available_at > now()`), `processing`, истёкший захват (`locked_until < now()`), `dead`, возраст старейшей незавершённой записи; `event_outbox` с `published_at IS NULL` и её возраст; число записей карантина |
| DLQ / Ожидают обработки / Outbox / Карантин (4 полосовых индикатора) | То же по сервисам: `state='dead'`; `state IN ('pending','processing')`; `published_at IS NULL`; `event_rejections` или `ml_rejected_messages` |
| Поступление событий в inbox | `event_inbox.received_at`, разбивка «сервис: топик» |
| Успешно обработано | `event_inbox.processed_at` при `state='done'` |
| DLQ: последние записи | `event_inbox` с `state='dead'`: id, topic, attempts, received_at, available_at, первые 300 символов `error`; до 20 записей на сервис |
| Карантин: последние записи | `event_rejections` / `ml_rejected_messages`: topic, partition_id, смещение, received_at, `left(error,300)` |
| Outbox: старейшие неопубликованные | `event_outbox`: id, topic, created_at, время ожидания |
| Запуски координатора по состояниям | `analysis_runs.state`: `RUNNING` — сейчас; `COMPLETED`/`PARTIAL`/`FAILED`/иное — по `created_at` за период |
| Запуски в проекции эксперта | `scans.status`: `PENDING`/`RUNNING` — сейчас; итоговые — по `started_at` за период |
| Завершённые запуски по состоянию | `analysis_runs.finished_at` |
| Длительность запусков и её статистика (медиана, 95-й процентиль, максимум) | `finished_at − created_at` у закрытых запусков, у которых есть хотя бы одна строка `analysis_tasks`. Импорт отчётов и отказы до планирования исключены |
| Задания анализаторов без результата | `analysis_tasks.result IS NULL` у запусков `RUNNING`, число с истёкшим `deadline_at`, ближайший срок |

`payload` нигде не выводится и роли недоступен. Решения эксперта и оценки модели
на дашборд не вынесены: их показывает интерфейс модуля.

## Остановка и удаление

```sh
# остановить и удалить только контейнер Grafana; данные стенда не затрагиваются
bash scripts/stack.sh -f deploy/observability.compose.yml --profile observability rm -sf grafana
# при необходимости удалить только данные самой Grafana
docker volume rm codesec_grafana-data
```

Не используйте `down -v`: эта команда удаляет тома всех БД стенда. Перед обычным
`bash scripts/stack.sh down` удалите контейнер Grafana командой выше. Иначе
Compose не увидит его в загруженных файлах и не сможет удалить сеть
`codesec_default`, пока Grafana к ней подключена. По той же причине обычный
`up` без файла профиля выводит предупреждение о «orphan containers». Оно не
мешает работе.

Отзыв роли, по желанию:

```sh
for pair in integration-db:integration coordinator-db:coordinator clang-db:clang \
  semgrep-db:semgrep gitleaks-db:gitleaks expert-db:expert \
  model-registry-db:model_registry ml-inference-db:ml_inference; do
  bash scripts/stack.sh exec -T "${pair%%:*}" psql -U "${pair#*:}" -d "${pair#*:}" \
    -c 'DROP OWNED BY grafana_ro' -c 'DROP ROLE grafana_ro'
done
```

`DROP OWNED BY` у роли без собственных объектов только отзывает выданные ей права.

## Ограничения

- Дашборд опирается на DDL из `orchestrator/internal/durable/store.go`,
  `ml-service/async_store.py`, `orchestrator/internal/analysis/coordinator.go` и
  `orchestrator/internal/db/migrations/0001_init.sql`. Если имена столбцов
  изменятся, нужно править JSON и списки столбцов в `create-readonly.sh`.
  Скрипт в таком случае завершится ошибкой GRANT.
- Время перехода записи в `dead` не хранится. `available_at` у такой записи —
  время сбоя плюс задержка повтора.
- Kafka lag, состояние S3 и обратная запись в GitLab не показываются: их
  проверка описана в `docs/runbook.md`.
- Оповещений нет. Grafana не заменяет диагностику по runbook.
- Таблицы inbox и outbox не очищаются автоматически. Счётчики рассчитаны на индексы
  `inbox_pending` и `outbox_pending`, а графики за длинный период сканируют
  `event_inbox`. Запрос прерывается через 5 секунд по `statement_timeout`.
