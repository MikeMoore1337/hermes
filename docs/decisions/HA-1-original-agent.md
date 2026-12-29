# HA-1.1 · Кандидат для изолированных испытаний

[Эпик #1141](https://github.com/MikeMoore1337/hermes/issues/1141) и
[задача #1142](https://github.com/MikeMoore1337/hermes/issues/1142).
База Hermes `65f951dac4f223392619e03b0b0b0c97050bd0e8`. Ревизия тестового
сценария записывается отдельно при испытании. Решение ограничено стендом,
сохраняет [ADR-0001](ADR-0001-separate-repository.md) и
[ADR-0002](ADR-0002-workers-free-and-delivery-first.md).

## Что запускаем

Берём оригинальный образ Docker Hub NousResearch за digest конкретной платформы.
Не собираем производную версию. Можно повторить испытание без локального дерева
движка и без выполнения установщика на машине разработчика. При расхождении
отказываем в запуске. Для другой сборки понадобится новая сверка с Git,
зависимостями и отдельное решение.

| Объект | Проверенное значение |
|---|---|
| [Официальный выпуск](https://github.com/NousResearch/hermes-agent/releases/tag/v1.1.2) | Аннотированный тег `v1.1.2`, объект `e143806669d1f8ae13c5d965afc4959afe017f7a` |
| [Исходники](https://github.com/NousResearch/hermes-agent/tree/d8778557d325ba4ad5c7da02ec9717c7e7b72e66) | Commit `d8778557d325ba4ad5c7da02ec9717c7e7b72e66`, дерево `61ffd07a37b424c45b58928ceb7d7e8d2cf7c0a7`, LICENSE MIT (Nous Research) |
| Индекс Docker Hub на момент проверки | `sha256:9f8dd7b15c93167a77a9fc0b72eca822d1ff35c322f5cdd0381c3bb18ca3d312` |
| Идентификатор сборки для linux/amd64 | `nousresearch/hermes-agent@sha256:308bac0793647f1280ffd03c3f9c923ff783df005856398ec4d3bd2bf53d4a42` |
| Конфигурация образа | `sha256:6f33359c3906f10c36f41a16dd643ed8b29d747fa43ba84ac7a0a4a468821e35` |

В upstream `.github/workflows/docker.yml` перед сборкой вызывает
`scripts/write_install_stamp.py`, Dockerfile добавляет путь PM и создаёт
`/etc/hermes/image-provenance.json`. В нём версия пакета из `pyproject.toml`
равна **1.0.6**. В `/opt/hermes/install-stamp.json` версии base/display равны
**1.1.2**, distance 0, dirty false, source ci, distribution docker, обновления
external. Оба файла содержат полный commit. В `hermes_cli/version_info.py`
приоритет у штампа, затем у локального Git, иначе версия неизвестна. Нулевой
commit не даёт происхождения, для git-штампа учитывается расхождение с HEAD.
Лаборатория отклоняет любой такой fallback.

[Проверка](../../scripts/ha1_candidate.py) сопоставляет RepoDigests, локальный ID,
ОС и архитектуру. Из ещё не запущенного контейнера читаются оба маркера, десять
файлов исходной ревизии и метаданные пяти библиотек транспорта и обработки
ответов. Воспроизвести сверку исходников можно в отдельном временном Git-каталоге
с помощью `git fetch --depth=1 --no-tags https://github.com/NousResearch/hermes-agent.git refs/tags/v1.1.2:refs/tags/v1.1.2`,
`git fsck --no-dangling`, `git rev-parse 'v1.1.2^{commit}' 'v1.1.2^{tree}'`
и `git show d8778557d325ba4ad5c7da02ec9717c7e7b72e66:uv.lock | sha256sum`
для каждого пути из SOURCE в бинарном канале. Файлы совпали побайтно, включая
`pnpm-lock.yaml` и `uv.lock`. В образе проверены Python 3.14.9, openai 2.54.0,
httpx 0.28.1, websockets 15.0.1, pydantic 2.14.4, aiohttp 3.14.5.
После допуска в изоляции CLI показал `Hermes Agent v1.1.2`, `upstream d8778557`,
а `get_version_info()` вернул полный commit. Основание доверия ограничено
официальным реестром, Git, неизменяемым digest и выборочной сверкой.
Независимая подпись, полная воспроизводимость сборки и аудит зависимостей
здесь не проверялись.

## Совместимость с v1.1.2

Сохраняем [решение #464](../operations/plugin-review-offline.md) о повторном
использовании существующих контрактов и [границы #470](../audits/H-470-final-independent-acceptance-2026-11-05.md).
Путь проекта слева, точка подключения в проверенном дереве upstream справа.
«Код» означает чтение исходников без активации функции. Матрица описывает
варианты будущих проверок. Разрешений на подключение она не выдаёт.

| Функция проекта | Точка v1.1.2 | Разрыв и решение | Основание | Дальше |
|---|---|---|---|---|
| Workers AI · `plugins/cloudflare-workers-ai-free` | `hermes_cli/plugins_manifest.py`, model-provider | `requires_hermes` задаёт нижнюю границу. Проверить загрузку, Free-only, общую квоту, запрет платного fallback | Код | HA-2 #1145 |
| Commander · `device_fabric` | `hermes_cli/plugins_context.py`, register_tool | Требуются отдельный клиент, права на чтение и подтверждения записи, условия #297. Не наследовать доступ BRC | Код | HA-3 #1149, #1150 |
| Ops Watch · `ops_watch/core.py` | register_tool и register_hook | Читать готовую сводку #1134. Проверить дедупликацию событий, сохранить владельца таймеров | Код | HA-4 #1151 |
| Research Scout · `research_scout/core.py` | register_tool | Сохранить allowlist и происхождение материалов, проверить отказ источника | Код | HA-4 #1152 |
| QA Advisor · `qa_advisor/core.py` | register_tool | Привязать отчёт к разрешённым репозиторию, SHA и run. Нет прав на изменение PR | Код | HA-4 #1153 |
| Engineering Control · `qa_advisor/engineering_feed.py` | register_hook, register_tool | Проверить четыре модуля и повторы событий, не дублировать обработку #1128 | Код | HA-4 #1153 |
| Control Center · `plugins/hermes-control-center/dashboard` | `gateway/webapp_listener.py`, dashboard | Есть отдельный Webapp. Проверить совместимость панели, авторизацию, согласовать интерфейс | Код, наличие Webapp проверяется отдельно | HA-5 #1154, #1155 |
| Память | `tools/memory_tool.py`, register_memory_provider | Проверить границы профиля, удаление, экспорт и восстановление. История сессии проверяется отдельно от памяти | Код | HA-2 #1146 |
| Навыки | `tools/skills_tool.py`, `hermes_cli/plugins_admission.py` | Сохранить review и откат #464. Не импортировать рабочие навыки и не включать автообновление | Код | HA-2 #1146 |
| Делегирование | `tools/delegate_task_tool.py`, `gateway/session_policy.py` | Проверить наследование ограничений и бюджета, остановку дочернего процесса | Код | HA-2 #1147 |
| Расписания | `cron/scheduler.py` | Проверить пропущенный запуск, повторы и единственного владельца расписания | Код | HA-2 #1148, HA-6 #1157 |

## Разделение с v0.22.2

Сейчас `scripts/h01_ops_agent_service.py` передаёт ограниченное событие
одноразовому процессу H-01. Его временный HERMES_HOME, лимиты, guard и
`deploy/require-patched-agent-image.sh` со значением `bounded-v0222`
остаются без изменений. Сохраняем и отдельную CLI-проверку `deploy/smoke.sh`.
Патч и запрет набора `hermes-cli` не доказывают ограничение новых
`gateway/session_policy.py` и плагинов. Повторно проверить права в HA-2/HA-3.
Запрет старой полной службы сохраняется, сосуществование разбирает #1158.

На стенде штатный CLI обращается к Gateway через его локальный канал,
Gateway обращается к имитатору по loopback. Из H-19 заимствован способ
наблюдать запросы Chat Completions, без MCP и выдачи команд инструментам.
Тестовый профиль переживает смену процесса только внутри одного испытания.
Нет общих данных с H-01, YFC и Second Brain. За пределами стенда обновление,
восстановление и проверка ёмкости относятся к HA-7.
