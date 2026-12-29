# Hermes - original Harness² upstream (optional developer integration)

This is a **thin bridge to the unmodified upstream**, not another optimizer, agent executor, importer, skill manager or Hermes runtime service. Dependency: [Toolkit #421](https://github.com/MikeMoore1337/ai-development-toolkit/issues/421), original [google-research/harness2](https://github.com/google-research/harness2) `main@1cfe254e8d25b15f37048c3730134686abe60335` (Apache-2.0).

## Required installation

On a separate **unprivileged Linux/WSL2 developer environment** install the original Harness² using Toolkit `integrations/harness2/install.sh install`. Do **not** install into production Hermes, VPS, BRC/Commander or a folder with project credentials. Do not add Python 3.12 packages to Hermes runtime. This integration does not download, modify or fork upstream.

Use only the official upstream CLI through the Hermes source-only helper:

```bash
bash scripts/harness2_upstream.sh status
bash scripts/harness2_upstream.sh setup-preview lab
# If upstream LAB setup was separately authorized and completed:
# bash scripts/harness2_upstream.sh check --bench lab
# If official upstream has already generated and judged results:
# bash scripts/harness2_upstream.sh report --bench lab --k 1 --mode parallel
```

The helper *only* checks pinned SHA/origin/marker and forwards to official `harness2-setup --dry-run`, `harness2-check` and read-only `harness2-report`. No `harness2` optimization run, `harness2-judge` (which can call a model), model calls, benchmark jobs or production activity can be launched through this integration. It does not parse or ingest agent transcripts, save credentials, write Hermes database or approve a new skill. A configured benchmark may perform preflight/network checks; never interpret that as a completed evaluation.

Source compatibility is limited to original JobBench, LAB and WorkBuddy-Bench. Hermes #465/#349 evaluation evidence remains independent and **not** an official Harness² benchmark. To use Hermes tasks directly as an upstream benchmark requires additional supported upstream development, **not** a replacement optimizer in Hermes.

This repo does **not** contain Harness² source. If the external installation is absent, all Hermes CI/release/runtime functions remain unchanged. When an official upstream benchmark is explicitly run later, preserve its original `runs/` outside Hermes; a useful read-only report requires actual official `judged.json` rows, and no improvement, safety or cost claims are inferred without those data.

Owner restrictions: no incremental spend, no paid API, no Codex/Claude CLI, no disabled-sandbox Codex runner. Nothing in this helper removes `eval_lane/owner_spend_lock.py` or authorizes model-backed execution.


## Чтение штатных результатов Harness² как внешних метаданных

Для **настоящего** `runs/.../summary.json`, сформированного официальной версией
Harness² в отдельной пользовательской установке, предусмотрен read-only импорт
`scripts/harness2_upstream_manifest.py` (добавлено по #629):

```bash
# Сначала проверь официальную установку.
bash scripts/harness2_upstream.sh status

# Только если существует настоящий результат, сгенерированный original upstream:
python3 scripts/harness2_upstream_manifest.py runs/<namespace>/<task>/summary.json
```

Путь должен быть **относительным и начинаться с** `runs/`; целевой каталог берётся из оригинального `HARNESS2_RUNS_DIR` (по умолчанию `source/runs`) внутри домашнего каталога пользователя. Корень за пределами `HOME` отклоняется. Запрещены
symlink, path traversal, крупные/неизвестные JSON, произвольные корневые каталоги
и неподтверждённый SHA источника. Из исходного `summary.json` выдаются только
проверенные на формат метаданные, собственный SHA256 файла и фиксированные флаги
`model_efficacy_verified=false`, `native_execution_observed=false`,
`review_status=SOURCE_METADATA_ONLY`. Не импортируются модельные тексты,
деливераблы, логи и секреты. Наличие файла не доказывает настоящий модельный
запуск и не означает согласия на использование выводов.

Этот JSON можно **вручную** приложить к существующим механизмам evidence Hermes.
Никакой автоматической записи в БД, обхода owner gate или новой системы
самообучения нет. Синтетические unittest проверяют только формат и отказы.

## Проверка импорта JobBench 29.12.2026

Для [#629](https://github.com/MikeMoore1337/hermes/issues/629) проверены четыре файла из группы `harness2`
[эксперимента pilot-v1](https://github.com/ash0ts/harness2-wandb/releases/tag/pilot-v1) от 19.10.2026.
В двух чистых средах Ubuntu 24.04 прошли установка оригинала через
[установщик Toolkit](https://github.com/MikeMoore1337/ai-development-toolkit/blob/57bfb9b29ba29fe3509ca5f445a10ff7927bc7df/integrations/harness2/install.sh),
проверка `status`, пробный `setup-preview jb` и чтение 4 из 4 файлов.
[Python](https://github.com/MikeMoore1337/hermes/actions/runs/52520062841/job/162486956810) вызывал
[`read_external_summary`](../../scripts/harness2_upstream_manifest.py) напрямую,
[второе задание](https://github.com/MikeMoore1337/hermes/actions/runs/52520062841/job/162486957229) - через
[`summary`](../../scripts/harness2_upstream.sh). В обоих случаях использован один
парсер. Совпали идентификаторы задач, SHA-256 до и после чтения и заявленные статусы.

### Источник и границы проверки

- [Настройки эксперимента](https://github.com/ash0ts/harness2-wandb/blob/13ce3dab910ab6f9729b3cc0dffeb7c7205d6338/showcase/pilot.json) указывают Harness²
  `1cfe254e8d25b15f37048c3730134686abe60335`, JobBench
  `d43a66575635da0d3f6cb9a20976dc1a60f3ffc9`, `zai-org/GLM-5.3-Flash`,
  `k=1`, `seed=42`. В [реестре запусков](https://github.com/ash0ts/harness2-wandb/blob/5b2230f9c8909c520778b510207f0c38ef69702c/results.json) для каждой
  задачи есть `jb-oc-agg1-s42-harness2/<домен>/<задача>/agg1` в фазе `adapt`.
- В ревизиях эксперимента из `runtime-provenance.json` и `phase-provenance.json`
  ([a7ecdfb](https://github.com/ash0ts/harness2-wandb/tree/a7ecdfbeb893157c2989d9d6ccbab5e960696b06),
  [412e02f](https://github.com/ash0ts/harness2-wandb/tree/412e02f9775725d724b0417b3b3140ba3adacd03),
  [6d1db15](https://github.com/ash0ts/harness2-wandb/tree/6d1db153031a5792abb956cf45894d5f9969aded))
  и в выпуске совпали Git-хеши всех 39 исходных Python-файлов каталога
  [`harness2/`](https://github.com/google-research/harness2/tree/1cfe254e8d25b15f37048c3730134686abe60335/harness2).
  Авторы [вызывают](https://github.com/ash0ts/harness2-wandb/blob/13ce3dab910ab6f9729b3cc0dffeb7c7205d6338/harness2/showcase/cli.py#L292)
  [штатный `run_task`](https://github.com/google-research/harness2/blob/1cfe254e8d25b15f37048c3730134686abe60335/harness2/core/schedule.py#L566-L665)
  через [собственный адаптер и генератор предложений](https://github.com/ash0ts/harness2-wandb/blob/13ce3dab910ab6f9729b3cc0dffeb7c7205d6338/harness2/showcase/experiment.py).
  Запуск авторами стандартного CLI отдельно не подтверждён.
- При [публикации](https://github.com/ash0ts/harness2-wandb/blob/13ce3dab910ab6f9729b3cc0dffeb7c7205d6338/harness2/showcase/report.py#L101-L138) авторы
  заменили локальные пути. Во всех четырёх строках [индекса](https://github.com/ash0ts/harness2-wandb/blob/5b2230f9c8909c520778b510207f0c38ef69702c/evidence/files.json)
  `sha256` опубликованной копии отличается от `source_sha256`. Проверены байты
  выгрузки. Исходные файлы до замены путей недоступны для сверки.

### Воспроизведение

[Одноразовая проверка](https://github.com/MikeMoore1337/hermes/blob/83e5b78e6d87ee8f34c72121829c0691f5f522a7/.github/workflows/h629-published-evidence.yml)
фиксирует команды, хеш установщика и чтение выбранных записей ZIP без запуска
кода эксперимента. SHA-256 архива `harness2-pilot-v1.zip` равен
`cc8e2a52ac749921600635c3e854b728af3b7490b30f30e8e428f93843411391`.
Внутри архива проверялись `evidence/arms/harness2/runs/jb-oc-agg1-s42-harness2/<каталог>/summary.json`
и соответствующие копии `evidence/arms/harness2/results/<каталог>.json`.

| Каталог | Статус из summary.json | SHA-256 опубликованных байтов |
| --- | --- | --- |
| `management_analysts__task1` | `ok` | `9059402f51d690d9d605fdd86d624cf2093f53361e18aca25b67bae0cb2cef0a` |
| `management_analysts__task2` | `ok` | `11ada4c1011321101976ab599005f0ec6f60cbbaa4bac1289a5995627f4ea19b` |
| `technical_writers__task1` | `ok` | `0c05c7fc764a6078021d5c6ce562f636fe2b056c8784a523e8ff2a0b63d69350` |
| `technical_writers__task2` | `partial` | `19b1bf6124a957d479c4a80b14d9eaf9fc64fe1956509bf2bd4f5aec9784aff9` |

Для повторного чтения в изолированной установке поместите только проверенные
файлы из `evidence/arms/harness2/runs/` в отдельный `$HOME/published/runs/`
с сохранением структуры каталогов. Неполный результат можно прочитать командой

```bash
export HARNESS2_RUNS_DIR="$HOME/published/runs"
bash scripts/harness2_upstream.sh summary runs/jb-oc-agg1-s42-harness2/technical_writers__task2/summary.json
```

Для этой задачи авторы указали `agent_no_output`. Успешное чтение сохраняет
`partial`. Все отчёты остаются `SOURCE_METADATA_ONLY`. Поля
`source_file_verified_as_genuine`, `native_execution_observed`,
`model_efficacy_verified` и `owner_approved` остаются `false`.
Hermes не запускал модель или судью. Оценка качества по-прежнему
`BLOCKED_BY_OWNER_POLICY / NOT_MEASURED`.

Два отчёта JobBench из [другой версии Harness²](https://github.com/kibria-miran/harness2/tree/b1cce0e5914c668bb57db3215b2fdac685b01d81)
с дополнительным полем `inputs` отклонены с `UNSUPPORTED_UPSTREAM_SUMMARY_SCHEMA`.
[Синтетические тесты](../../tests/test_harness2_upstream_manifest.py)
отдельно проверяют этот отказ и зависимость хеша от точных байтов файла.
Обычный CI не скачивает архив, данные эксперимента в Hermes не хранятся.
