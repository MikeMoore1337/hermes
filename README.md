<div align="center">

<img src="assets/branding/hermes-hero.svg" alt="Hermes Agent — независимый контур управления агентами, исследованиями, мониторингом и проверками" width="100%">

<br>

**Собственный контур агентных инструментов: наблюдаемость, исследования, контроль качества и управляемые действия.**

Hermes объединяет специализированные возможности вокруг проверяемых данных, явных разрешений и воспроизводимой доставки. Это **не форк** [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent) и **не замена** действующим системам YFC или Second Brain.

[**Возможности**](#возможности) · [**Карта компонентов**](docs/architecture/OVERVIEW.md) · [**Проверка состояния**](#проверка-состояния) · [**Быстрый старт**](#быстрая-проверка) · [**Документация**](#документация) · [**Задачи**](https://github.com/MikeMoore1337/hermes/issues)

[![Hermes repository checks](https://github.com/MikeMoore1337/hermes/actions/workflows/quality.yml/badge.svg?branch=main)](https://github.com/MikeMoore1337/hermes/actions/workflows/quality.yml)

</div>

---

## Что такое Hermes

**Hermes** - публичный репозиторий проекта. Здесь находятся интеграции, панель владельца, правила, проверки и средства поставки. Доступность исходников не даёт прав на рабочие системы. Границы проекта и точки входа собраны в [карте компонентов](docs/architecture/OVERVIEW.md).

## Проверка состояния

| Вопрос | Где проверить |
| --- | --- |
| Отработал ли H-01 и получен ли ответ модели? | [Таймер, результат запуска и событие](docs/operations/DEPLOYMENT.md#как-проверить-h-01) · [Приёмка #33](https://github.com/MikeMoore1337/hermes/issues/33) |
| Какая пара Commander обслуживает запросы? | [Журнал переключения, WSS, оба клиента и панель](docs/operations/DEPLOYMENT.md#как-проверить-пару-commander) · [Приёмка #297](https://github.com/MikeMoore1337/hermes/issues/297) |
| Есть ли путь возврата? | [Квитанция, резерв и условия отката](docs/operations/DEPLOYMENT.md#как-проверить-возможность-отката) |
| Что можно выпустить? | [Условия выпуска исходников](docs/operations/DEPLOYMENT.md#условия-выпуска) · [История запусков](https://github.com/MikeMoore1337/hermes/actions/workflows/production-deploy.yml) |

## Возможности

| Подсистема | Назначение | Исходники |
| :--- | :--- | :--- |
| **🔭 Ops Watch** | Сигналы инфраструктуры, инциденты, безопасные уведомления и проверка восстановления | [`ops_watch/`](ops_watch/) |
| **🔬 Research Scout** | Поиск научных публикаций, проверка метаданных, происхождения и достоверности источников; выводы проходят ручную экспертизу | [`research_scout/`](research_scout/) |
| **🧪 QA Advisor** | Анализ GitHub Actions и CI-сигналов, проверяемые свидетельства без права изменять чужие репозитории | [`qa_advisor/`](qa_advisor/) |
| **🖥️ Control Center** | Операторский интерфейс для наблюдения за компонентами, квотами, состоянием и доступными действиями | [`control_center/`](control_center/) |
| **⚡ H-01** | Разбор подходящего инцидента Ops Watch по расписанию без доступа к Commander | [Ограниченный обработчик](scripts/h01_ops_agent_service.py) |
| **Hermes Commander** | Связь ChatGPT и Codex с разрешёнными рабочими средами через MCP | [Маршруты и права](docs/architecture/OVERVIEW.md#каналы-commander) |
| **🛡️ Evaluation & Policy** | Offline-проверки ограничений, регрессий и нежелательных действий, тестовые сценарии и эталонные оценки | [`evals/`](evals/) · [`hermes_benchmark/`](hermes_benchmark/) · [`policies/`](policies/) |

> Здесь перечислены возможности кода. Запуск полного агента и Gateway требует отдельного решения в рамках [перехода на Hermes Agent](https://github.com/MikeMoore1337/hermes/issues/1141).

## Архитектура и границы

```mermaid
flowchart TB
    S["Разрешённые источники и сигналы"]
    O["Ops Watch"]
    R["Research Scout"]
    Q["QA Advisor"]
    C["Hermes Control Center"]
    H["Ограниченный H-01 runtime"]
    U["Оператор / ручное решение"]
    Y["YFC: собственный news pipeline"]
    B["Second Brain: отдельный vault"]

    S --> O
    S --> R
    S --> Q
    O --> C
    R --> C
    Q --> C
    C --> U
    O -. "только при выполнении условий" .-> H
    H -. "ограниченный результат" .-> C
    Y -. "отдельный владелец и контракт" .- C
    B -. "нет прямого доступа к vault" .- C
```

- **Изоляция:** инструменты, доступ к сети, данным и ресурсам ограничиваются отдельно; описание роли само по себе не является защитой.
- **Разделение ответственности:** рабочий новостной конвейер принадлежит [Your Fitness Coach](https://github.com/MikeMoore1337/your-fitness-coach); данные и vault принадлежат [Second Brain](https://github.com/MikeMoore1337/second-brain).
- **Никаких скрытых полномочий:** внешние публикации, новые поставщики, расходы и расширение доступа требуют предусмотренных проектом решений.
- **Не путать стадии:** реализация, offline-тесты, CI, merge, production snapshot и реальная активация сервиса подтверждаются независимо.

Подробности: [архитектурный обзор](docs/architecture/OVERVIEW.md) · [контракты владения](docs/architecture/OWNERSHIP.md) · [модель угроз](docs/security/THREAT_MODEL.md).

## Быстрая проверка

Для локальной проверки репозитория нужен **Python 3**. Базовые проверки и unit-тесты запускаются из корня, без ключей доступа и платных AI API:

```bash
python3 scripts/validate_repo.py
python3 scripts/check_policy_index.py
python3 scripts/check_markdown_links.py
python3 -m unittest discover -s tests -v
```

Основной CI запускает эти проверки, а также отдельные offline-сценарии оценки поведения. **Эти команды ничего не развёртывают**. Установка и выпуск описаны отдельно в [документации по доставке](docs/operations/DEPLOYMENT.md).

## Документация

| Начать с | Где читать |
| :--- | :--- |
| **Эксплуатация** | [Поставка и восстановление](docs/operations/DEPLOYMENT.md) · [Карта компонентов и свидетельства](docs/architecture/OVERVIEW.md) |
| **Правила работы в репозитории** | [AGENTS.md](AGENTS.md) · [принятые решения](docs/decisions/ADR-0002-workers-free-and-delivery-first.md) |
| **Система и границы** | [Архитектура](docs/architecture/OVERVIEW.md) · [Ownership](docs/architecture/OWNERSHIP.md) · [Security](docs/security/THREAT_MODEL.md) |
| **Разработка и поставка** | [Deployment](docs/operations/DEPLOYMENT.md) · [Дорожная карта](docs/roadmap/ROADMAP.md) |
| **Испытания и качество** | [Offline-evals](evals/) · [Бенчмарк](hermes_benchmark/) · [GitHub Actions](.github/workflows/quality.yml) · [Визуальная проверка Control Center](docs/ux/control-center-ui-evidence.md) |

## Как устроена работа

**Issue → отдельная ветка → PR → проверки → разрешённое объединение → подтверждённая доставка.**

Изменения проходят проверки именно той ревизии, которую предполагается поставлять. Production-доставка запускается вручную после отдельного разрешения владельца на конкретный cumulative SHA; работающий сервис проверяется отдельно. См. [правила для агентов](AGENTS.md) и [политику эксплуатации](docs/operations/DEPLOYMENT.md).
