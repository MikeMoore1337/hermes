<p align="center">
  <img src="assets/branding/hermes-hero.svg" width="100%" alt="Hermes - мониторинг инфраструктуры, проверок и рабочих сред">
</p>

<div align="center">

**Hermes** собирает сигналы об инцидентах и проверках GitHub в панели владельца. Через Commander можно работать с разрешёнными проектами на Linux и Windows.

[Карта компонентов](docs/architecture/OVERVIEW.md) · [Локальная проверка](#быстрая-проверка) · [Инструкции оператора](#проверка-состояния) · [Документация](#документация)

[![Проверки Hermes в main](https://github.com/MikeMoore1337/hermes/actions/workflows/quality.yml/badge.svg?branch=main)](https://github.com/MikeMoore1337/hermes/actions/workflows/quality.yml)

</div>

## Возможности

| Задача | С чего начать |
| --- | --- |
| Разобрать сбой сервиса | [Ops Watch](ops_watch/) сохраняет события и отмечает восстановление. [H-01](scripts/h01_ops_agent_service.py) может разобрать подходящий инцидент без терминала и доступа к Commander. |
| Понять, где нужно вмешаться | [Control Center](control_center/) показывает состояние компонентов и квоты. В [Operator Inbox](control_center/operator_inbox.py) собраны события, требующие внимания. |
| Проверить изменения в GitHub | [QA Advisor](qa_advisor/) собирает сигналы CI и PR. По ним можно перейти к исходной проверке и изучить причину сбоя. |
| Открыть рабочую среду | [Hermes Commander](docs/operations/h15-hermes-commander-routing.md) связывает ChatGPT и Codex с проектом через MCP. Доступ зависит от устройства, профиля и операции. |
| Найти научную публикацию | [Research Scout](research_scout/) собирает библиографию и проверяет метаданные DOI. Оценку выводов проводит специалист. |

### Пример разбора инцидента

1. Найдите событие в панели и сверьте время последнего обновления с источником.
2. Проверьте, запускался ли H-01 для этого события. Обработчик может пропустить цикл при отсутствии подходящего инцидента или ресурсов.
3. Сопоставьте результат разбора с новым сигналом Ops Watch. Восстановление подтверждается повторной проверкой сервиса.

> [!NOTE]
> Этот репозиторий содержит интеграции и конфигурацию для [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent). Оригинальный агент развивается отдельно. [План перехода](https://github.com/MikeMoore1337/hermes/issues/1141) и [стендовая проверка Gateway](docs/operations/HA-6-coexistence.md) описывают границы нового режима. Состояние запущенных служб нужно проверить на узле.

## Быстрая проверка

Из корня репозитория запустите проверки структуры, правил и локальных ссылок. Для них достаточно Python 3, ключи провайдеров не нужны.

```bash
python3 scripts/validate_repo.py
python3 scripts/check_policy_index.py
python3 scripts/check_markdown_links.py
```

Для полного набора модульных тестов подготовьте также Node.js 24, как в [GitHub Actions](.github/workflows/quality.yml).

```bash
python3 -m unittest discover -s tests -v
```

Для исследования поведения агента есть [сценарии оценки](evals/), [контрольные задания](hermes_benchmark/) и [правила допуска](policies/). Эти проверки выполняются отдельно от выпуска и подключения устройств.

## Проверка состояния

| Что нужно узнать | Где проверить |
| --- | --- |
| Дал ли H-01 ответ на инцидент? | [Таймер, результат запуска и событие](docs/operations/DEPLOYMENT.md#как-проверить-h-01) · [История #33](https://github.com/MikeMoore1337/hermes/issues/33) |
| Какая пара Commander обслуживает запросы? | [Журнал переключения, WSS, оба клиента и панель](docs/operations/DEPLOYMENT.md#как-проверить-пару-commander) · [История #297](https://github.com/MikeMoore1337/hermes/issues/297) |
| Какие операции разрешены на узле? | [Каналы Commander](docs/architecture/OVERVIEW.md#каналы-commander) · [Проверка профилей Linux и Windows](docs/operations/hc-host-transport.md) |
| Возможен ли откат? | [Квитанция, резерв и условия возврата](docs/operations/DEPLOYMENT.md#как-проверить-возможность-отката) |
| Что поставлено на сервер? | [Условия выпуска](docs/operations/DEPLOYMENT.md#условия-выпуска) · [История запусков](https://github.com/MikeMoore1337/hermes/actions/workflows/production-deploy.yml) |

## Архитектура и границы

```mermaid
flowchart TD
    O["Ops Watch"] --> C["Control Center"]
    Q["QA Advisor"] --> C
    R["Research Scout"] --> C
    O -.->|"Подходящий инцидент"| H["H-01"]
    H -->|"Результат разбора"| C
    C --> U["Решение оператора"]
```

Работа Commander регулируется отдельно. Подключение устройства само по себе не даёт прав на выполнение команд. Новые поставщики, расходы, расширение доступа и внешние публикации требуют согласования.

Новостной конвейер принадлежит [Your Fitness Coach](https://github.com/MikeMoore1337/your-fitness-coach). Личные заметки [Second Brain](https://github.com/MikeMoore1337/second-brain) остаются в отдельном хранилище без прямого доступа из Hermes.

## Документация

- **Архитектура** · [Карта компонентов](docs/architecture/OVERVIEW.md) · [Ответственность проектов](docs/architecture/OWNERSHIP.md) · [Модель угроз](docs/security/THREAT_MODEL.md)
- **Разработка** · [Правила репозитория](AGENTS.md) · [Решения по доставке](docs/decisions/ADR-0002-workers-free-and-delivery-first.md) · [Проверка панели](docs/ux/control-center-ui-evidence.md)
- **Эксплуатация** · [Поставка и восстановление](docs/operations/DEPLOYMENT.md) · [Дорожная карта](docs/roadmap/ROADMAP.md) · [Открытые задачи](https://github.com/MikeMoore1337/hermes/issues)

Изменения проходят через задачу, отдельную ветку, PR и проверки. Для ручного выпуска владелец отдельно подтверждает конкретный SHA. После доставки исходников каждую службу проверяют отдельно.
