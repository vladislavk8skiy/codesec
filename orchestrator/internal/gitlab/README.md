# Интеграция с GitLab Self-Managed

Сервис принимает настоящий webhook, сохраняет его в собственной БД и публикует
`scan.requested` через outbox. Он не читает БД анализаторов, экспертов или ML.
Обратные события преобразуются в статусы коммита через GitLab Commits API.

## Конфигурация

| Переменная | Назначение |
| --- | --- |
| `GITLAB_BASE_URL` | Адрес GitLab, доступный сервисам, например `http://gitlab:8081` |
| `GITLAB_TOKEN` | Токен для записи статусов коммитов |
| `GITLAB_WEBHOOK_SIGNING_KEY` | Подписывающий ключ Standard Webhooks (`whsec_...`); при настройке подпись обязательна |
| `GITLAB_WEBHOOK_SECRET` | Альтернативный секрет для `X-Gitlab-Token`, если signing key не настроен |
| `GITLAB_PROJECT_IDS` | Разрешённые числовые ID через запятую; пустое значение запрещает проекты, явное `*` разрешает все проекты выбранного экземпляра |
| `EXPERT_BASE_URL` | Адрес экспертного интерфейса для ссылки из статуса коммита |

`POST /webhooks/gitlab` поддерживает push ветки и открытые merge requests
(open/reopen/update). Удаление ветки, теги, закрытые MR и прочие события
возвращают `202 ignored`. Для fork MR должны быть разрешены оба проекта;
анализируется коммит исходной ветки, статус записывается в исходный проект.
Адрес репозитория и заголовок экземпляра сверяются с настроенным GitLab.
Учётные данные в URL репозитория не принимаются.

Дедупликация использует `webhook-id`, затем совместимый `Idempotency-Key`;
для более старых экземпляров допускается `X-Gitlab-Event-UUID`. UUID самой
настройки webhook не подходит: он одинаков для разных доставок. Повторная
доставка того же сообщения сохраняет один `scan_id`; повторное использование
ID с изменённым содержимым отклоняется. Для сравнения используется
канонический JSON: GitLab может менять сериализацию при повторе. HMAC
проверяется по исходным байтам до разбора JSON. Разные события push и MR могут
создавать отдельные проверки одного коммита.

Подписки потребителя: `scan.started`, `analysis.completed`, `ml.score.completed`.
Статусы `codesec/analysis` и `codesec/ml` отражают выполнение компонентов.
Частичный/неуспешный анализ даёт `failed`; предложения ML не считаются
одобрением изменения. Настройка блокировки слияния — отдельная политика.
Поздний `running` не перезаписывает завершённый результат; старый запуск
не перезаписывает результат нового запуска того же коммита и ветки.

## Настоящий локальный стенд

Дополнение `deploy/gitlab.compose.yml` запускает GitLab CE 19.5.3 с отдельными
томами. GitLab доступен из Docker как `http://gitlab:8081`, с компьютера —
`http://127.0.0.1:8081`. Встроенные clone-ссылки используют внутреннее имя;
скрипт для локального push заменяет только адрес сервера на адрес с хоста.
На ARM используется `linux/amd64` с эмуляцией; первый запуск может занимать
несколько минут. Профиль не запускается вместе с основным стендом автоматически.

```bash
docker compose -p codesec --env-file .local/compose.env \
  -f docker-compose.yml -f deploy/gitlab.compose.yml --profile gitlab up -d gitlab

python3 scripts/gitlab-setup.py --phase configure --bootstrap-local \
  --env-file .local/compose.env
# Пересоздать integration и анализаторы с обновлёнными переменными окружения.
python3 scripts/gitlab-setup.py --phase push --env-file .local/compose.env
python3 scripts/gitlab-setup.py --phase verify --env-file .local/compose.env
python3 scripts/gitlab-setup.py --phase resend --env-file .local/compose.env
```

Configure создаёт приватный проект и webhook с подписью HMAC (Standard Webhooks). Режим `--bootstrap-local`
создаёт в локальном GitLab временный PAT администратора и разрешает webhook
на адреса внутренней Docker-сети; он ограничен localhost и предназначен для
этого демонстрационного экземпляра. Во внешней установке используется
предоставленный оператором токен с подходящими правами. Секреты сохраняются
в локальный env-файл с правами `0600` и не выводятся в терминал.

Push отправляет существующий коммит проекта antirez/kilo, использованный
в предыдущих проверках модуля, в ветку `main` пустого приватного проекта; последующие запуски используют новую ветку. Код для
проверки не генерируется. Verify получает статусы из настоящего GitLab API
и завершается ошибкой при failed/skipped или тайм-ауте. Метаданные запуска
сохраняются в `.local/gitlab-demo.json`. Resend повторяет настоящую доставку
через GitLab API и проверяет сохранение исходного `scan_id`.

Проверки Go: криптографическая проверка заголовков выполняется локально;
`TestActualGitLabStatusOrdering` использует настоящий GitLab и отдельную БД,
требует `GITLAB_TEST_DSN`, `GITLAB_TEST_PROJECT_ID`, `GITLAB_TEST_COMMIT_SHA`,
`GITLAB_TEST_REF`, `GITLAB_TEST_REPO_URL`, `GITLAB_BASE_URL`, `GITLAB_TOKEN`.

Контракты сверены с первоисточниками:

- <https://docs.gitlab.com/user/project/integrations/webhooks/>
- <https://docs.gitlab.com/user/project/integrations/webhook_events/>
- <https://docs.gitlab.com/api/commits/#set-commit-pipeline-status>
