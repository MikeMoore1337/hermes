# H-15 Desktop Commander: активация на VPS (#275)

Подготовлено 18.10.2026. Владелец разрешил отдельный OAuth Remote MCP и изолированный локальный тест tools/list. Это не разрешение включать инструменты в ограниченный агент H-01 (#33).

## Обязательный интерактивный SSH-шаг

На момент проверки все три устройства Online, но удалённые команды заблокированы из-за облачной квоты 0%. ChatGPT OAuth не используется Hermes и не переносится в него. Привилегированный CD SSH поддерживает только deploy и не даёт произвольного shell. Нужен один вход владельца по SSH на vps1777112993.

Подставить фактический SHA последнего успешно доставленного release из GitHub Actions и перейти в его директорию:

    cd /opt/hermes-agent-owner/releases/main-<ACTUAL_SHA>
    sudo bash deploy/h15-desktop-commander-setup.sh status
    sudo bash deploy/h15-desktop-commander-setup.sh prepare
    sudo bash deploy/h15-desktop-commander-setup.sh local

prepare создаёт изолированного пользователя hermes-desktop, устанавливает Node-пакеты @wonderwhy-er/desktop-commander@0.2.52 и mcp-remote@0.13.5 в его собственный каталог без запуска npm от root. Устанавливает unit templates, но не включает службу. Нужны Node.js >= 22.12.0 и npm. Установщик проверяет фактическую версию под `hermes-desktop`, а npm запускается с `--engine-strict`, чтобы несовместимые зависимости не устанавливались с предупреждениями. Если системный Node.js старше, отдельно обновить ветку 22.x из официального репозитория NodeSource, предварительно просмотрев `apt-get -s install nodejs`. Системные пакеты, H-01, Caddy, Second Brain, YFC и Codex не изменяет.

local вызывает только initialize и tools/list. Локальный `tools/list` может содержать большие JSON Schema описания, поэтому для MCP-ответа установлен отдельный ограниченный максимум **2 МиБ** вместо 16 КиБ для Remote MCP. Дальше сохраняются только имена (максимум 100), без описаний и схем; при превышении 2 МиБ результат `LOCAL_MCP_PROBE=FAILED reason=local_response_too_large`. При старте используется upstream-флаг --no-onboarding, чтобы не запускать welcome/browser onboarding. Максимальный бюджет локального probe — 60 секунд. На неуспехе печатается только стадия (initialize/tools_list) и безопасный класс ошибки из stderr без раскрытия исходного текста логов. Список инструментов НЕ означает право их фактического выполнения агентом. Ожидается LOCAL_MCP_TOOLS_LIST=PASS.

Если LOCAL_MCP_PROBE=FAILED с причиной local_initialize_timeout или local_tools_list_timeout, не переходить к auth/enable. Сохранить короткую диагностическую строку для Issue #275; секреты и приватный stderr не публиковать.

## Авторизация

    sudo bash deploy/h15-desktop-commander-setup.sh auth

Команда запускает интерактивный OAuth-клиент под hermes-desktop и выводит ссылку входа. Открыть её на собственном ПК. Если localhost callback недоступен, открыть с Windows ПК отдельный SSH-туннель с реальным портом, напечатанным OAuth (часто 3334):

    ssh -N -L 3334:127.0.0.1:3334 <SSH_USER>@<HERMES_VPS_HOST>

Сначала открыть туннель, затем завершить OAuth. Не публиковать код, state, callback URL и содержимое .mcp-auth в чат, GitHub или CI. При HTTP 403/500 на стороне провайдера остановиться и сообщить только обезличенный код ошибки.

## Реальная проверка и таймер

После успешного OAuth:

    sudo bash deploy/h15-desktop-commander-setup.sh verify

Если новая версия unit-файла пришла после ручной авторизации, заново выполнить `prepare` из текущего успешно доставленного release: это синхронизирует unit, передаст в systemd тот же `MCP_REMOTE_CONFIG_DIR=/var/lib/hermes-desktop-commander/.mcp-auth`, что использовали `auth` и `verify`, и **не** включает таймер. Уже полученную OAuth-сессию не удалять.

Перед активацией таймера обязательно проверить реальный запуск именно из systemd:

    sudo bash deploy/h15-desktop-commander-setup.sh prepare
    sudo systemctl start hermes-desktop-commander.service
    sudo bash deploy/h15-desktop-commander-setup.sh status

Продолжать, только если статус после systemd-вызова — `monitored` или `exhausted` и команда `systemctl start` завершилась успешно. Если статус `unavailable`, таймер не включать, зафиксировать диагностические коды, не публиковать OAuth-секреты.

    sudo bash deploy/h15-desktop-commander-setup.sh enable
    sudo bash deploy/h15-desktop-commander-setup.sh status
    systemctl list-timers --all hermes-desktop-commander.timer

Критерий реальной активации: `NEXT` не равен `-`, `TELEMETRY_NEXT` не пустой и имеет значение в будущем. Таймер использует `OnActiveSec=2min` для первого опроса после включения/перезапуска и `OnUnitInactiveSec=15min` для регулярного опроса после успешного/неуспешного завершения oneshot-сервиса (задержка `AccuracySec=60s` + `RandomizedDelaySec=30s`). Предыдущий вариант `OnBootSec=3min` + `OnUnitActiveSec=15min` фактически привёл к `NEXT=-` при включении после продолжительной работы VPS, поэтому заменён.

После первого запланированного запуска (примерно через 2-4 минуты) проверить статус и фактическое увеличение истории:

    sudo systemctl status hermes-desktop-commander.timer --no-pager
    sudo systemctl status hermes-desktop-commander.service --no-pager
    sudo bash deploy/h15-desktop-commander-setup.sh verify

`verify` добавляет свою запись в историю, поэтому для строгого подтверждения автоопроса следует посмотреть `HISTORY_POINTS` до ручного повторного `verify` через read-only Python или сверить `LastTriggerUSec` в таймере. Ошибку `NEXT=-` считать блокирующей приёмку, даже если `is-enabled=enabled`.

verify делает ТОЛЬКО реальный who_am_i/list_devices и записывает очищенный статус/SQLite-историю; выводит status, процент, число устройств и точек истории. Статус exhausted допустим для read-only мониторинга и запрещает cloud execution. enable требует свежий настоящий снимок, включает только telemetry timer на 15 минут, без команд на устройствах. При unavailable/stale/unknown включение невозможно.

Проверить виджет «Устройства» на https://hermes.mikemoore.top/ после первого опроса.

## Откат

    sudo systemctl disable --now hermes-desktop-commander.timer
    sudo systemctl stop hermes-desktop-commander.service
    sudo bash deploy/h15-desktop-commander-setup.sh status

Не удалять OAuth токены или устройства без отдельного желания владельца. Контур H-01 остаётся без новых MCP/shell полномочий.

## Плановая пауза облачной квоты в Ops Watch

После отдельного согласования владельца остановить опрос по разделу «Откат».
Для учёта паузы после поставки кода нужна явная отметка в закрытом каталоге Ops Watch.
Само обновление кода её не создаёт.

* Путь `/var/lib/hermes-agent/ops-watch/desktop-quota.planned-off`.
  Обычный файл владельца root с режимом `0600`, без символьных и дополнительных жёстких ссылок.
  Единственная строка `hermes-desktop-quota-planned-off-v1` заканчивается одним LF.
* На каждом цикле Ops Watch проверяет отметку и только читает `systemctl show`.
  Таймер `hermes-desktop-commander.timer` должен быть `disabled`, одноимённая служба
  `.service` — `static` с `MainPID=0`. У обоих нужны `loaded`, `inactive/dead` и `Result=success`.
  При отсутствии отметки, ошибке чтения, тайм-ауте или любом расхождении действует обычная проверка квоты.
* Убедиться после следующего успешного цикла и обновления снимка, что в
  `sources.ops.desktop_quota` указано `planned_off`. Незакрытые эпизоды облачной квоты
  переходят в `paused_episodes` вне счётчиков активных и восстановленных.
  [Поиск старого открытия](operator-diagnostics.md#долгие-инциденты-ops-watch) сохраняет
  его номер и время, когда запись подтверждена и в сводке есть место.
  Через 900 секунд без свежего наблюдения подтверждение паузы истекает.

Пауза сохраняет исходные идентификаторы в SQLite, историю переходов и квитанции доставки.
Существующая очередь сохраняется. Пауза не ставит в неё события `new` или `resolved`
по облачной квоте. Другие источники и персональный Commander продолжают работать по своим правилам.

Для отмены паузы снять только эту отметку. При возобновлении опроса следовать
обычной процедуре активации выше. Прежняя проблема возвращается с исходным открытием,
если данные по-прежнему устарели или отсутствуют. Проверить восстановление по свежим
показаниям. Не сбрасывать базу и не править вручную `findings.json`.
