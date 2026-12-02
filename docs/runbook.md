# Запуск и сопровождение локального стенда

Архитектура и границы ответственности описаны в [architecture.md](architecture.md).
Пользовательские сценарии интерфейса — в [user-guide.md](user-guide.md).
Все команды ниже выполняются из корня `code/`. Нужны Docker с Compose v2,
Python 3 и Git; для исходных репозиториев и сборки требуется сетевой доступ.
На ARM локальный GitLab запускается с эмуляцией `linux/amd64`.

## Конфигурация и сборка

```sh
python3 scripts/configure.py
./scripts/stack.sh config --quiet
./scripts/stack.sh build
./scripts/stack.sh up -d --no-build
./scripts/stack.sh ps -a
```

`stack.sh` всегда использует project `codesec`, `.local/compose.env`, основной
Compose-файл и дополнение GitLab. Профиль GitLab при этом не включается сам.
Перед каждой командой wrapper вызывает `configure.py`: существующие секреты
сохраняются, недостающие создаются, `SOURCE_REVISION` обновляется до HEAD с
суффиксом `-dirty` при незакоммиченных изменениях. Env-файл имеет права `0600` и
игнорируется Git. Сохраняйте его вместе с данными стенда: новый набор паролей
не перенастраивает пользователей уже инициализированных PostgreSQL volumes.
Команда `config --quiet` проверяет Compose без печати раскрытых секретов.

При первом старте `init` должен завершиться с кодом 0 после создания topics и
bucket. `model-init` затем публикует первую production-модель на реальном CSV
Juliet и также завершается с кодом 0. При уже существующем alias он не обучает
модель повторно и не заменяет назначенную версию. Непрерывно работают восемь
прикладных сервисов и восемь PostgreSQL, Kafka и S3. UI доступен на
`http://127.0.0.1:8080/ui/` при стандартном `EXPERT_PORT=8080`.

### Статус проверки сборки на 31.10.2026

Первоначальные попытки самостоятельной сборки финальных Dockerfiles не прошли
загрузку metadata/HEAD из публичных registry: наблюдались EOF, HTTP Bad Gateway
и неверный media type ответа proxy. Это были фактические ошибки сборки; наличие
закреплённого digest само по себе их не устраняет.

Для сквозной проверки **этой сессии** были собраны временные образы из уже
имеющегося локального кэша и свежего прикладного кода. Такой обход не является
инструкцией установки на новую машину и не подтверждает воспроизводимость
полной сборки. Временные Dockerfiles и логи находятся вне репозитория в `/tmp`;
финальные Dockerfiles не заменены этими вариантами.

После восстановления доступа повторные самостоятельные сборки финальных
Dockerfiles Go-анализаторов и ML завершились успешно: получены локальные образы
`codesec-analyzer:verified` и `codesec-ml:verified`. ML-сборка заново установила
полный lock зависимостей, выполнила `pip check`; новый образ загрузил настоящую
production-модель из реестра. Первоначальная сквозная проверка использовала
временные образы. Затем стенд пересоздан на самостоятельно собранных образах,
а `verify-platform.py --fault-isolation` повторно прошёл на порту 8080:
SARIF/бизнес-отчёты, feedback, перенос и отказ expert-db. Настоящий GitLab
push/resend также прошёл на окончательном коде.

Для своей установки проверяйте итог команды `./scripts/stack.sh build`, а затем
повторяйте сквозную проверку запущенных образов. Успешная компонентная сборка в
одной сессии не доказывает воспроизводимость полной установки на другой машине
или побитовое совпадение результатов. Такие свойства здесь не заявляются.

`REGISTRY` по умолчанию задаётся в локальной конфигурации как `mirror.gcr.io`.
Другой публичный endpoint можно проверить отдельной командой:

```sh
REGISTRY=docker.io ./scripts/stack.sh build
```

Не удаляйте закреплённые digest ради обхода сетевой ошибки. Ручной `up --no-build`
может использовать старый локальный тег: после изменения кода проверяйте, что
нужный образ действительно пересобран и контейнер пересоздан.

## Проверка готовности

```sh
./scripts/stack.sh ps -a
./scripts/stack.sh logs --tail 80 init model-init
./scripts/stack.sh logs --tail 80 coordinator expert integration ml-inference
curl --fail --silent http://127.0.0.1:8080/healthz
./scripts/stack.sh exec -T ml-inference python3 -c \
  "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=5).read().decode())"
./scripts/stack.sh exec -T kafka /opt/kafka/bin/kafka-consumer-groups.sh \
  --bootstrap-server kafka:9092 --all-groups --describe
```

У Go health поля `pending`, `dead`, `outbox_pending`, `rejected_records` относятся
только к БД данного сервиса. `degraded` при `dead` или карантине имеет HTTP 200,
поэтому зелёный Compose health не означает отсутствие проблем в очередях.
Health не заменяет проверку Kafka lag, S3 и обратной записи в GitLab.

ML health возвращает 503 до загрузки совместимой модели. После загрузки
показывает `active_model`, `registry_status`, `model_ready`, `serving_cached`.
При временном отказе реестра уже загруженная модель работает из памяти;
`registry_status=unavailable` и `serving_cached=true` показывают этот режим.
После перезапуска первая загрузка снова требует реестра. HTTP 404/отказ в
доступе/несовместимая модель делают новые задания неготовыми; alias проверяется
каждые 10 секунд. Счётчики `dead`/`pending` всё равно нужно проверять отдельно.

## Настройка настоящего локального GitLab

```sh
./scripts/stack.sh --profile gitlab up -d gitlab
./scripts/stack.sh --profile gitlab ps gitlab
python3 scripts/gitlab-setup.py --phase configure --bootstrap-local
./scripts/stack.sh up -d --no-build --force-recreate \
  integration analyzer-clang analyzer-semgrep analyzer-gitleaks coordinator
python3 scripts/gitlab-setup.py --phase push
python3 scripts/gitlab-setup.py --phase verify
python3 scripts/gitlab-setup.py --phase resend
```

Порядок существенен: **configure → пересоздание сервисов → push → verify →
resend**. `configure` записывает токены и адрес GitLab в env-файл; `restart`
существующего контейнера не применяет изменённые переменные. `coordinator`
пересоздаётся вместе с анализаторами, поскольку также может обращаться к
репозиторию при разрешении SHA.

GitLab доступен с компьютера на `http://127.0.0.1:8081`, из сервисов — на
`http://gitlab:8081`. Первый запуск может занимать несколько минут. Режим
`--bootstrap-local` работает только с localhost: создаёт временный root PAT,
разрешает локальные webhook-запросы, создаёт приватный проект и подписанный
webhook на `http://integration:8080/webhooks/gitlab`. Он предназначен для этого
локального экземпляра. Для существующего внешнего GitLab предоставляются
подходящий токен и адреса через параметры/локальную конфигурацию.

`push` отправляет существующий коммит antirez/kilo
`323d93b29bd89a2cb446de90c4ed4fea1764176e`; тестовый исходный код не генерируется.
Первый push использует `main`, следующие — новую ветку. `verify` ждёт реальные
статусы `codesec/analysis` и `codesec/ml`; failed/skipped и тайм-аут приводят к
ненулевому exit code. `resend` просит настоящий GitLab повторить доставку и
проверяет, что сохранился исходный `scan_id`. Состояние проверки хранится в
`.local/gitlab-demo.json`. При нестандартном порте UI передайте configure
соответствующий `--expert-url`, чтобы ссылки из GitLab вели на доступный адрес.

Статусы показывают выполнение анализа и ML, а не отсутствие уязвимостей или
одобрение изменения экспертом. Настройка merge policy в GitLab выполняется
отдельно. GitLab Runner и CI сборки самого модуля для этой интеграции не нужны.

Расширенная проверка уже работающего стенда:

```sh
python3 scripts/verify-platform.py
# Отдельная проверка отказа экспертной БД и последующего восстановления:
python3 scripts/verify-platform.py --fault-isolation
```

Обе команды изменяют локальный стенд: создают бизнес-отчёт, сохраняют ручное
решение «недостаточно оснований», запускают повторную проверку и сравнивают перенос метки.
Вариант `--fault-isolation` дополнительно временно останавливает `expert-db`,
делает настоящий push и запускает БД в `finally`. Запускайте его при свободном
стенде. Результат сохраняется в `.local/platform-verification.json`.

## Модели и экспертная разметка

Посмотреть текущую рабочую версию без вывода токена:

```sh
./scripts/stack.sh exec -T ml-inference python3 - <<'PY'
from mlops import RegistryClient
record = RegistryClient().alias('warning-triage', 'production')
print({'model': record['model'], 'version': record['version'],
       'sha256': record['artifact']['sha256'],
       'calibration_version': record['metadata']['calibration']['version']})
PY
```

Опубликовать кандидата на существующем наборе, не меняя production:

```sh
./scripts/stack.sh run --rm --no-deps model-init python3 publish.py \
  --dataset data/juliet-c-clang18-v1.csv
```

Только явный `--activate` назначает опубликованного кандидата рабочим.
`publish.py --if-missing` — bootstrap, а не команда обновления. Публикация
версии неизменяема; alias меняется отдельно. Для задания версия уже закреплена
в `ml_job_models`, поэтому смена alias не меняет повтор этого задания.

Read-only экспорт фактических ручных решений:

```sh
mkdir -p .local/exports
./scripts/stack.sh run --rm --no-deps \
  --volume "$PWD/.local/exports:/exports" ml-inference \
  python3 export_feedback.py --output /exports/expert-feedback.csv
```

Будут созданы CSV и `.metadata.json`. Экспорт обращается только к API реестра.
Последний ответ «недостаточно оснований»/снятие разметки исключает предыдущий окончательный
ответ того же отпечатка. Пустой набор допустим; метки не создаются автоматически.
Обучение и проектная калибровка от экспорта не запускаются. CSV группируется по
репозиторию: один проект не становится несколькими независимыми проектами.

Рабочая модель `warning-triage/2` обучена на Juliet; политика
`warning-context-v2` удаляет обнаруженные именовые подсказки `good`/`bad`
и CWE-маркеры на входе модели. Исходный CSV сохранён для аудита; область
поддерживаемых правил и структурные шаблоны Juliet остаются ограничениями.
Межпроектная полнота, устойчивость к ошибкам разметки и проектная калибровка
для нового репозитория этой эксплуатационной проверкой не доказаны.

## Диагностика очередей и восстановление

Сначала проверьте логи конкретного сервиса, его БД, Kafka и доступность S3.
Временные ошибки inbox повторяются до 12 попыток с задержкой до 60 секунд.
Ожидание зависимости (например, оценки ML пришли раньше проекции анализа в `expert`)
попыток не расходует: событие повторяется каждые 15 секунд и переходит в `dead`, только
если зависимость не появилась за 24 часа с момента приёма.
Outbox повторяет отправку; ожидающие записи не нужно удалять или копировать.
После аварийного завершения lease может оставаться занят до 90 секунд.
Перезапуск контейнера не возвращает `dead` в работу и не отменяет уже
подтверждённый Kafka offset.

Пример просмотра очереди **экспертного** сервиса:

```sh
./scripts/stack.sh exec -T expert-db psql -U expert -d expert -c \
  "SELECT id,topic,state,attempts,available_at,locked_until,error FROM event_inbox WHERE state <> 'done' ORDER BY received_at LIMIT 30;"
./scripts/stack.sh exec -T expert-db psql -U expert -d expert -c \
  "SELECT id,topic,created_at,published_at FROM event_outbox WHERE published_at IS NULL ORDER BY created_at LIMIT 30;"
./scripts/stack.sh exec -T expert-db psql -U expert -d expert -c \
  "SELECT topic,partition_id,offset_id,error,received_at FROM event_rejections ORDER BY received_at DESC LIMIT 30;"
```

Для другой очереди выберите БД её владельца из таблицы архитектуры. В Python-БД
карантин называется `ml_rejected_messages`, колонка offset — `message_offset`.
Не переносите записи между БД сервисов: это разные подписчики и предметные
состояния. Полное содержимое payload может содержать исходный код проекта;
для первичной диагностики достаточно метаданных и причины ошибки.

После устранения причины допустим точечный ручной replay одной `dead`-записи.
Следующий пример применим к экспертной проекции; замените UUID и проверьте,
что причина исправлена и предметный результат ещё имеет смысл повторять:

```sh
./scripts/stack.sh exec -T expert-db psql -U expert -d expert \
  -v event_id=UUID_НУЖНОГО_СОБЫТИЯ <<'SQL'
BEGIN;
SELECT id,topic,state,attempts,error FROM event_inbox
 WHERE id=:'event_id'::uuid FOR UPDATE;
UPDATE event_inbox
 SET state='pending',attempts=0,available_at=now(),locked_until=NULL,
     lock_token=NULL,processed_at=NULL,error=NULL
 WHERE id=:'event_id'::uuid AND state='dead';
COMMIT;
SQL
```

Replay не откатывает предметные данные, уже опубликованный `FAILED` или
закрытый координатором запуск. Для завершившегося/просроченного анализа либо
ML-задания с непригодной закреплённой версией создайте новый запуск после
исправления причины. У координатора задания имеют собственный deadline
(по умолчанию 45 минут), а recovery закрывает отсутствующий результат ошибкой;
поздняя доставка уже закрытый запуск не переоткрывает.

`event_rejections`/`ml_rejected_messages` — карантин невалидных конвертов, не
обычная очередь повторов. Исправление требует анализа исходного сообщения и
публикации корректного события с контролем идентификаторов; универсального
replay-инструмента пока нет. Сброс всей consumer group не является точечным
восстановлением и может повторно доставить другие события.

## Остановка, данные и эксплуатационные границы

```sh
./scripts/stack.sh stop
# Повторный запуск существующих образов и данных:
./scripts/stack.sh up -d --no-build
# Удаление контейнеров и сети с сохранением именованных volumes:
./scripts/stack.sh down
```

Если нужен локальный GitLab после остановки/удаления контейнеров, включите
профиль: `./scripts/stack.sh --profile gitlab up -d --no-build`. Сам по себе
обычный `up` этот профиль не включает.

Отдельного backup/restore runbook, HA, PostgreSQL-репликации и failover в стенде
нет. Kafka, S3 и Docker-хост общие, хотя прикладные БД разделены. Kafka хранит
события 14 суток по конфигурации создания topics; автоматической очистки БД,
версий моделей, S3-артефактов и объектов-сирот нет.

UI/API эксперта не имеют аутентификации и RBAC, Kafka использует PLAINTEXT без
SASL/TLS, сервисы разделяют S3-ключи. Реестр имеет Bearer read/write tokens,
webhook — проверку подписи/секрета, но это не обеспечивает изоляцию всех
внутренних каналов. Публикация UI ограничена loopback; доступ к внутренней сети
и env-файлу означает существенные права на данные стенда. Для внешнего
развёртывания эти границы требуют отдельной реализации и проверки.
