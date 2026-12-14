# H-18: локальная инвентаризация v0.22.2, 14.12.2026

Связано: [#185](https://github.com/MikeMoore1337/hermes/issues/185),
[#199](https://github.com/MikeMoore1337/hermes/issues/199) и
[ADR-0002](../decisions/ADR-0002-workers-free-and-delivery-first.md).
Отсрочка полного аудита сохраняется. Эти данные не являются разрешением
на запуск агента и не создают общий блокер функциональных релизов.

## Объект и границы

- Локальный Docker Desktop, существующий образ
  `nousresearch/hermes-agent@sha256:a11574b7fe8e1631d7d88d556677dac693bc058abf558cdeb899155688c1bf05`,
  `linux/amd64`. Агент не запускался. Локальный image save без pull дал архив
  SHA256 `c1c314f65624d99233f4fe4c3a9debf5006e6928c08a446034bb733c759846d8`.
- Полученный read-only из Docker Hub platform manifest имеет SHA256
  `a11574b7fe8e1631d7d88d556677dac693bc058abf558cdeb899155688c1bf05`;
  его config digest `sha256:02e7aa0e84123fa0e9b22686e7a2bfb7d85fd59821d4d28812a3e07f3061cf41`
  совпадает с config локального архива, в обоих 37 слоёв. Это не подписанная
  source-to-image attestation и не проверка каждого layer blob из registry.
- Полученный index имеет SHA256
  `36099926da316742423544e055d4734777105ffe6341873af5459b957d0c2919`
  и два platform descriptor: `linux/amd64` указывает на `a11574b7...`,
  `linux/arm64` — на `6793b8c8...`. В этом index иных descriptors нет;
  это не исключает существование отдельных external attestations.
- Запрос GitHub repository attestations для точного amd64 digest вернул
  HTTP 404. Это не доказывает отсутствия attestations в других хранилищах.
- Изолированный контейнер на локальном `python:3.14-slim`, `--pull never`,
  `--network none`, read-only root, non-root, `--cap-drop ALL`, ограничение
  ресурсов; архив и исполняемый файл смонтированы только для чтения, Docker
  socket не монтировался. Результаты и временные файлы оставлены локально.

## SBOM и историческое расхождение

Официальный Linux архив [Syft 1.57.2](https://github.com/anchore/syft/releases/tag/v1.57.2)
совпадал с digest GitHub Release API: SHA256
`ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b`.
Подпись издателя и source-to-binary attestation не проверялись.
Запрос GitHub SLSA attestation для этого архива вернул HTTP 404; другие
доступные подписи этим запросом не проверены.

Syft каталогизировал сохранённый Docker archive: **2066 artifacts**
(1038 Rust, 412 npm, 317 Python, 274 Debian, 23 binary, 2 Go). Получены
native JSON (23 066 567 B, SHA256
`071b5bddcfac75920f5c22eed437cc44a90d57992b64d3291051d428835ac32c`),
CycloneDX 1.7 JSON (SHA256
`2464851ff74cc6d18afa6d3c708484dc24dff4526d084cbd411ac8e696f692c9`)
и SPDX 2.3 JSON (SHA256
`6bd7efa2fe51683e797a1f28ebf38c9fbb5e97eb61893fd6c0d4ac2b912fab83`).
Все три файла разобраны как JSON; полная проверка внешними схемами и полнота
инвентаря/лицензий **NOT_VERIFIED**. Сравнение количества с прежним запуском
не является доказательством изменения пакетов: версии и настройки Syft различны.

Syft снова показал reconstructed manifest digest `sha256:6ba8a846b9179ad61c85fd8aff77750d6e5c177e40dbf2ed444988f905fd524d`,
а не опубликованный `sha256:a11574b7...`. Все 37 digest слоёв в Syft metadata
совпали с `rootfs.diff_ids` config из Docker archive; ни один не совпал с
digest соответствующего опубликованного registry layer. Размеры всех слоёв
также различались. Таким образом, наблюдённое расхождение связано с
представлением локального архива и слоёв, а не доказывает разные source
commits или подмену образа. Это не криптографическое доказательство полного
соответствия содержимого registry и локального архива.

Исторический лимит валидатора 12 000 000 B отклонил реальный новый native
JSON до проверки его полей. Лимит увеличен до 32 000 000 B на отчёт, manifest
остался ограничен 16 384 B; негативный тест сохраняет отказ на превышении.
Archive-отчёт с именем `/input` не содержит нужной self-reported идентичности
RepoDigest и всё равно не принимается существующим валидатором как pinned scan.

## CVE scan

Официальный Linux архив [Trivy 0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0)
совпадал с digest GitHub Release API: SHA256
`c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`.
DB загружена отдельно из `ghcr.io/aquasecurity/trivy-db:2`, schema 2,
`UpdatedAt=2026-12-13T19:11:20.665019061Z`, локальный `trivy.db` SHA256
`fb1a7a6d1478d85c70ba7d05ff578d9e9b5f090daa4b658e65b1d0257b4ff21e`.
`gh attestation verify` подтвердил SLSA provenance этого Linux архива для
`aquasecurity/trivy`, signer `.github/workflows/reusable-release.yaml`, source
commit `4443afacf0ed5869ea54462418ba06d9aaecdc0d`; исполняемый файл извлечён
из этого архива. Отдельная проверка publisher signature и immutable OCI digest
базы не проводилась.
Сам scan сохранённого Docker archive выполнен в контейнере `network none`
со `--offline-scan`, отключёнными обновлениями DB/checks и без Docker socket.

Native JSON: 27 579 921 B, SHA256
`d9c46abbc3a5f465c60b6d0e556989a8fb57aa0efdb482a9af8e78415e8772cb`.
Trivy сообщил **17 CRITICAL, 746 HIGH, 3592 MEDIUM, 1605 LOW, 53 UNKNOWN**:
6013 записей и 4588 различных ID. Эти числа не сопоставимы напрямую с прежним
отчётом: база и версия сканера изменились. Severity — оценка сканера, не
подтверждение достижимости. Все записи требуют проверки по источнику и контексту.

| Наблюдение Trivy в исходном архиве | Пакет/версия | FixedVersion в Trivy |
| --- | --- | --- |
| CVE-2026-102268 | PyJWT 2.13.0 | 2.14.0 |
| CVE-2026-6653 | libxml2 `2.12.7+dfsg+really2.9.14-2.1+deb13u3` | нет |
| CVE-2026-60002 | openssh-client `1:10.0p1-7+deb13u4` | нет |
| CVE-2026-43185 (теперь HIGH) | linux-libc-dev 6.12.111-1 | 6.12.115-2 |
| CVE-2026-111497 | brotlicffi 1.2.0.2; libbrotli1 1.1.0-2+b7 | 1.2.1.0; 1.1.0-2+deb13u1 |
| CVE-2026-112393, 112398, 112403, 112900, 96639 | Pillow 12.3.0 | 13.0.0 |
| CVE-2026-144304 | certifi 2026.5.20 и 2026.6.17 | 2026.10.18 |
| CVE-2026-139281, 143060, 98432, 99083, 99362 | linux-libc-dev 6.12.111-1 | зависит от записи; 143060 без версии |

Короткие номера в строках выше имеют префикс `CVE-2026-`. Дополнительные
данные о версиях: [Debian Brotli](https://security-tracker.debian.org/tracker/CVE-2026-111497),
[Pillow 13.0.0](https://github.com/python-pillow/Pillow/blob/main/docs/releasenotes/13.0.0.rst),
[certifi advisory](https://github.com/advisories/GHSA-6q48-6c7w-9gw2).
Достижимость новых находок и совместимость потенциальных обновлений **INCONCLUSIVE**.
`linux-libc-dev` — headers; оценка работающего ядра и ksmbd остаётся отдельной.

Существующий локальный кандидат `sha256:90e878c4af899364fb56be9e7c4f5e96ca06c4741b6c94cc79260f07f919ebe9`
с PyJWT 2.15.1 отдельно проверен в контейнере `network none`, non-root и
read-only: синтетическая RS256 подпись прошла, проверка чужим ключом отклонена.
Это узкая проверка библиотеки, не полная функциональная совместимость и не
подтверждение установки кандидата на VPS или исправления исходного образа.
Повторный Trivy scan архива кандидата той же базой и в том же изолированном
режиме: **16 CRITICAL, 740 HIGH, 3584 MEDIUM, 1605 LOW, 53 UNKNOWN**;
записей для PyJWT и CVE-2026-102268 не обнаружено. Raw JSON SHA256
`765b119aa1cb8802e7140dad1ba8baa3010d7b24cdd5d14d41cfaee27076a5da`.
Это результат конкретной базы, не утверждение об отсутствии всех PyJWT CVE.

## Не подтверждено

Полнота SBOM, подпись Syft и базы, signed provenance поставщика образа,
соответствие всех исходников образу и актуальное состояние runtime **NOT_VERIFIED**.
Локальный исходный образ не равен доказательству текущего VPS или production.
Raw SBOM и scanner reports не публиковались.
