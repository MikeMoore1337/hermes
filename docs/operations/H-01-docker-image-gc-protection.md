# H-01 #33: сохранение закреплённого Docker-образа при штатной очистке

Статус: **SOURCE FIX / NOT INSTALLED** на дату 2026-11-06. Этот документ и
`deploy/hermes-docker-gc.sh` сами по себе не изменяют VPS.

## Независимые доказательства проблемы

На реальном `vps1777112993`:
- источник H-01 установлен по `7cc4237721107434425c0e7638606aeb6296e253`;
- `hermes-h01-ops-agent.timer` enabled/active, 35 мин + randomized 3 мин;
- H-01 service за 6 ноября: шесть `BLOCKED/patched_image_not_verified`, без
  полезного модельного цикла;
- файл pin указывает на точный `sha256:1ae52b578f5944510beabfa71aaf1d469f24ad69258a38840cce02d57e89ea79`,
  но `docker image inspect` возвращает `No such image`;
- root-installed ежедневная `docker-gc.timer` 06.11.2026 в 04:29 MSK
  запустила существующий `/usr/local/sbin/docker-gc.sh`, включающий
  `docker image prune -af --filter until=168h`. Прямой журнал удаления
  конкретного образа не сохранился. Это **возможная причина**, не доказанный
  точный timestamp удаления.

Docker официально считает образы без container references неиспользуемыми
при `prune -a` и поддерживает отрицательный label filter:
https://docs.docker.com/reference/cli/docker/image/prune/

## Подготовленное исправление (только репозиторий)

`scripts/h01_docker_gc_safe.py` допускает mutating GC только с paired policy и
точными заранее согласованными identity пар; прежний широкий legacy apply,
включая builder/image prune, блокируется. **Перед любым mutating
действием** он проверяет прежний pin через тот же `safe_image()`: точный
image ID/digest, архитектуру AMD64, upstream commit и bounded-policy label.
После GC повторяет проверку. Если pin отсутствует/неверен, GC блокируется,
не выбирает другой образ и не запускает модель. Это fail-closed поведение;
при отсутствии pin потребуется отдельный разбор предотвращения заполнения диска.

`deploy/hermes-docker-gc.sh` является будущей заменой
`/usr/local/sbin/docker-gc.sh`. Он использует существующие systemd service и
таймер. Пакеты для таймера согласуются по тому же списку точных identity, что
и ручной запуск. [Формат и правила пакета](H454-paired-rollback-gc.md).

## Production gate (только после отдельного разрешения владельца)

1. Сохранить копию **установленного** `docker-gc.sh`, его SHA256, и
   текущие `docker-gc.timer/service` и H-01 unit, без сброса статусов.
2. Восстановить **именно** ранее проверенный локальный derivative H-01,
   строго сопоставить digest, AMD64, `hermes.base.commit` и
   `hermes.native.tool.policy`. Ни `latest`, ни слепого `docker pull`,
   ни непроверенной замены runtime.
3. На установленном release SHA выполнить **read-only**
   `python3 -B -m scripts.h01_docker_gc_safe --dry-run` с
   `/opt/hermes-agent-owner`; ожидать `DRY_RUN/pin=VERIFIED`.
4. Только после отдельного production-approval и preflight заменить
   **существующий** `/usr/local/sbin/docker-gc.sh` на review-tested
   `deploy/hermes-docker-gc.sh` с правами root:root 0755.
   При ошибке немедленно откатить только этот файл из сохранённой копии.
   Не трогать unit/timer, H-01 reservation, creds, сети, Docker runtime.
5. Проверить сохранность image ID, отсутствие новых H-01 `BLOCKED` и обычную
   работу Ops Watch, Research Scout, Command Center и новостей YFC. Для
   приёмки таймера проверить фактический запуск согласованного разового
   пакета и следующий тик с paired dry-run.

## Дополнительная проверка selector

В Ops Watch новые природные события #138 и #263 `drain_failures` уже
перешли в `resolved` (#263 закрыто #264). Предыдущая реализация H-01
выбирала максимальный `ADVISOR_CANDIDATE` из истории, не сверяя
канонические **текущие** incidents. Исправление в
`scripts/h01_ops_agent_service.py` добавляет read-only `read_current`
и исключает завершённые episodes до расходования reservation. Отказ чтения
источника остаётся fail-closed, никаких replay и новых model calls.

**Definition of Done** остаётся незавершённым до успешного естественного
живого `status=PASS`, `quality=PASS`, доказанной квоты/стоимости и
устойчивого эксплуатационного периода. Никакой искусственной записи или
сброса reservation ради PASS.

## 02.12.2026 — архивированный H-01 и восстановление ежедневного GC

Диск Hermes VPS общий с Financial Horizon. Увеличение текущего диска **невозможно по решению владельца**; не считать расширение вариантом восстановления. Owner разрешил полное удаление неиспользуемого Squid и восстановление автоматической очистки. Удаление Squid выполняется отдельно, после проверки зависимостей; его конфигурация не заменяется новым proxy.

Наблюдаемое состояние: установленный GC возвращает BLOCKED / h01_image_pin_not_verified; старый rollback GC dry-run eligible=3, expired=0. Точный закреплённый H-01 образ был ранее проверен, архивирован и удалён из локального Docker ([receipt #454](https://github.com/MikeMoore1337/hermes/issues/454#issuecomment-7237819207)). Не восстанавливать большой образ на почти полном диске.

Добавлена отдельная opt-in ветка `ARCHIVED_VERIFIED` в существующем GC. При обычном установленном образе политика и проверка `safe_image()` не меняются. Для намеренно архивированного образа владелец создаёт root-owned 0600 `/etc/hermes-agent/h01-gc-archive.json` только после сверки ранее проверенного восстановимого архива с независимой квитанцией:

```json
{"schema":1,"image_id":"sha256:<exact existing pin>","archive_path":"/root/<private-directory>/candidate.tar.zst","sha256":"<independently verified archive SHA-256>"}
```

GC проверяет неизменённый pin, права, приватный абсолютный путь, отсутствие симлинков, SHA-256 архива и успешный инвентарь Docker (точный образ отсутствует), состояние H-01 inactive/failed; повторяет проверку после GC. Установленный, но неподтверждённый образ, некорректный архив/receipt, сбой Docker inventory, отсутствующий opt-in либо изменившееся состояние — BLOCKED. Pin, H-01 runtime/timer, guard доступа к модели, retention и защита томов сохраняются. Прежние широкие GC_JOBS не запускаются; apply требует paired policy и согласованные точные пары. Это не разрешение на загрузку образа или запуск H-01. Хеш подтверждает совпадение с отдельно проверенной квитанцией, а не самостоятельно проведённый restore.

Операторская установка: exact-SHA CI/review и отдельный owner gate, проверить архив по исторической квитанции, установить только согласованный код через штатный release lifecycle, создать приватный receipt без перезаписи, выполнить --dry-run. После доказанного исключения параллельного Docker rollout и сохранности rollback pins применить только отдельно согласованные identity через адресный режим; никаких blanket prune или удаления volumes. Существующий service без identity откажет; регулярный timer ещё требует решения. Rollback: удалить только созданный receipt (вернётся исходный fail-closed), восстановить прежний код штатным механизмом. Отдельно проанализировать исключённые rollback-объекты; не снимать preserve flags и не удалять mount references вслепую. Пока кандидат не проверен на реальном VPS, состояние NOT_INSTALLED / GC_NOT_VERIFIED.
