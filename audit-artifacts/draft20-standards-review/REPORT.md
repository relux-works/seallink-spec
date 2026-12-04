# Инженерная приёмка SealLink v1.0.0-draft.20

**Вердикт — NO-GO для заморозки v1.0.0-rc1, даже если Go и Rust воспроизведут все 2 857 строк эталона. Обнаружено пять блокеров.** Остальные замечания: 5 High, 4 Medium и 6 Low. Четыре затрагивают решения верификатора, пятый — сам контракт независимой приёмки. Формулы, предикаты и идентификаторы расходятся на одних и тех же входных данных.

База — подписанный тег `v1.0.0-draft.20`, коммит `e28f381ac290cb6ac3a0d2368449585fa0393f85`, дерево `a8a424f6f69c564cd4e9e0e4abc1fa869be6ca64`. Ветка доставки — `audit/draft20-standards-review`. Все номера строк исходников относятся к этой ревизии. Для точного совпадения с тегом использован отдельный клон. Дата проверки — 4 декабря 2026 года.

## Что блокирует заморозку

| № | Влияние | Расхождение и наблюдение | Критерий закрытия |
|---|---|---|---|
| B1 | Blocker | При handover из терминальной головы в `seq=3` следующей эпохи нормативная формула допускает три изменения записи, Python — два. Первый checkpoint новой эпохи обязан копировать прежний корень. Выбранная формула определяет, записывать ли долговременный `LOG_COMPROMISED`. [SPEC-05:185](../../spec/SPEC-05-contracts-and-credentials.md#L185), [формула:211](../../spec/SPEC-05-contracts-and-credentials.md#L211), [Python:10808](../../tools/seallink_verifier.py#L10808), [разбор](logs.md) | Определить число допустимых изменений, включая вклад промежуточных эпох. Закрепить соседние значения на границе и состояние журнала в переносимых векторах. |
| B2 | Blocker | Историческое неавторское значение должно оставаться инертным, в том числе при произвольных байтах. Оба SPV-пути сначала декодируют значение в UTF-8 и могут вернуть `TICKET_PROOF_INVALID` до установления авторства. Tier-1 и Tier-2 способны разойтись и в противоположную сторону при неминимальном push авторской записи. [SPEC-02:131](../../spec/SPEC-02-ledger-and-names.md#L131), [правило авторства:145](../../spec/SPEC-02-ledger-and-names.md#L145), [SegWit:4415](../../tools/seallink_ref.py#L4415), [legacy:4657](../../tools/seallink_ref.py#L4657), [разбор](chain.md) | Разделить извлечение исходных байтов, установление авторства и проверку содержимого. На обоих путях сравнить результаты одного и того же префикса истории до и после следующего законного self-update. |
| B3 | Blocker | Итог Tier-2 зависит от пагинации. Финальная полная проверка name-value и раздельности ролей выполняется в цикле обновлений. Разрешённое пустое продолжение может завершить историю по подлинному курсору, который не сохраняет результат этой проверки. [Профиль:68–71](../../profiles/PROFILE-artifact-v1.md#L68), [закрытый курсор:130](../../schemas/profile-artifact.schema.json#L130), [цикл:12525](../../tools/seallink_verifier.py#L12525), [финал:12655](../../tools/seallink_verifier.py#L12655), [разбор](chain.md) | Задать достаточное доверенное состояние или изменить правила завершения. Проверить одинаковые вердикт, код и состояние для одной истории при всех допустимых разбиениях. |
| B4 | Blocker | Для известного типа Tier-2 разрешена страница до 4 194 304 B. Публичный метод знает тип, однако до типовой проверки применяет общий предел 1 048 576 B. Интервал `(1 MiB, 4 MiB]` целиком получает `WIRE_SIZE`. [Профиль:50](../../profiles/PROFILE-artifact-v1.md#L50), [реестр:451](../../registry/object-types.json#L451), [вход:12237](../../tools/seallink_verifier.py#L12237), [передача:2087](../../tools/seallink_verifier.py#L2087), [лимит:1973](../../tools/seallink_verifier.py#L1973), [наблюдения](recovery.md) | Применить профильный лимит на штатном типизированном входе, сохранить общий предел для неизвестного типа. Добавить переносимые граничные случаи для обоих входов. |
| B5 | Blocker | Для всех 90 случаев матрицы §7 требует отсутствующее `case.id`; закрытая схема не допускает его добавления. Эталон берёт `case.code`, а нормативный пример использует третье написание. В восьми строках `REFUSE` код пуст вопреки §7.1. Для прямых наборов не полностью определены состав и идентификаторы строк. [Контракт:274](../../vectors/RUNNERS.md#L274), [строки и пример:290–298](../../vectors/RUNNERS.md#L290), [эмиссия:680](../../tools/speclint.py#L680), [сверка 2 857 строк](release-gate.log) | Опубликовать однозначную схему вывода по каждой секции, включая булево false и вложенные проверки. Проверить новый образец и все три независимо полученных файла. |

## Остальные замечания

Каждый пункт описывает отдельное наблюдаемое последствие. Номера исправлений в changelog иногда повторно используются для разных изменений.

| Влияние | Наблюдение | Свидетельство |
|---|---|---|
| High | Штатный переход головы лога 2→4 сохраняет пустой массив peaks. На этих положительных данных доказуемы две вершины. На следующем шаге код условно пропускает проверку при неполном наборе вершин. | [Проверка на двух неизменённых векторах](logs.md), [verifier:10277](../../tools/seallink_verifier.py#L10277) |
| High | Cold walk с настроенным TrustedEpochAnchor может успешно завершиться у genesis того же log_id, не подтвердив достижение закреплённой транзакции. Это различие между проверкой идентификатора эпохи и выполнением локальной политики доверия. | [Постусловие и анализ путей](logs.md), [SPEC-05:157](../../spec/SPEC-05-contracts-and-credentials.md#L157), [verifier:9817](../../tools/seallink_verifier.py#L9817) |
| High | Публичный verify_assent допускает anchor_time без anchor_height и применяет допуск исторической проверки в live-режиме. Обычный путь вызова из invocation передаёт параметры парой. Поведение закреплено в self-test. | [SPEC-05:53](../../spec/SPEC-05-contracts-and-credentials.md#L53), [verifier:8194](../../tools/seallink_verifier.py#L8194), [положительные контроли](chain.md) |
| High | При extend сначала проверяется backing grant. Более ранний отказ способен изменить код ответа и оставить незаписанным закрытие старого opener_auth_seal. На обычном продлении сохранено исходное значение seal. | [SPEC-06:181](../../spec/SPEC-06-grants-and-delegation.md#L181), [порядок в коде](recovery.md) |
| High | Пять архивных HTML на seallink.org (draft.3–.7) побайтово расходятся с исходными GitHub Release assets. Пересборка тега воспроизводит текущие ответы сайта. Их Markdown совпадает. Для draft.19 и .20 совпадают оба формата. | [Имена, SHA-256, HTTP и исходная сборка](site.md), [исходные sidecars](site-originals.log) |
| Medium | Проза window_only запрещает issuance_txid; схема допускает отдельный batch_proof, а Python отвергает его с WIRE_MEMBER. | [SPEC-06:160](../../spec/SPEC-06-grants-and-delegation.md#L160), [разбор](chain.md) |
| Medium | ADR-027 называет лимиты размера транзакций полными консенсусными пределами. В nc28.0 вес стандартной транзакции, консенсусные весовые ограничения и сериализованный размер — разные величины. | [ADR-027:31](../../decisions/ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md#L31), [сверка с исходниками nc28.0](recovery.md) |
| Medium | При ручном запуске публикация сайта проверяет меньше сведений об источнике Go/Rust, чем release: отсутствуют эквивалентные требования к repo_commit и toolchain. Обе версии проверяют дайджест и число строк сравнением с живым Python. | [Сопоставление шагов workflow](release.md) |
| Medium | В runner пропуск журнала описан как передача None, схемы auth_challenge/auth_upgrade требуют journal, а dispatcher для отсутствующего поля создаёт локальный журнал. Все замороженные 79+25 security-кейсов этих двух runner содержат поле. | [RUNNERS:71](../../vectors/RUNNERS.md#L71), [dispatcher:411](../../tools/build_security_suite.py#L411), [dispatcher:567](../../tools/build_security_suite.py#L567), [матрица исправлений](fixes.md) |
| Low | Примечания к релизу указывают ноль исключений в vectors-only. Локальный strict-semantic зарегистрировал 22 исключения на ref. Они не засчитаны в числитель; все заранее установленные минимумы соблюдены. | [Протокол](mutations-vectors-only.log), [релиз:298](../../.github/workflows/release.yml#L298) |
| Low | Текст «hitting the bound» противоречит включительной верхней границе 16 384, принятой профилем и реализациями. | [SPEC-02:320](../../spec/SPEC-02-ledger-and-names.md#L320), [разбор](chain.md) |
| Low | Текстовая грамматика HTTPS допускает запрос без пути, тогда как regex схемы/проверка требуют слеш. Запрет фрагмента `#` присутствует. | [SPEC-01:233](../../spec/SPEC-01-wire-and-crypto.md#L233), [проверка схем](recovery.md) |
| Low | Метки DEC/FIX местами расходятся между changelog, ADR и векторами. Для FIX-26 нет отдельного определения на теге; для FIX-40 есть суммарное историческое свидетельство. | [Поимённо FIX-01…40](fixes.md), [примеры меток](logs.md) |
| Low | В CI и release переменная PYTHONHASHSEED игнорируется из-за -I. Два процесса используют рандомизацию, но назначенные значения 1 и 42 не воспроизводимы этими командами. | [Наблюдение интерпретатора](hashseed.log), [workflow:146](../../.github/workflows/release.yml#L146) |
| Low | 108 элементов секции verdicts включают 102 записи с верхнеуровневым полем verdict, два булева результата и четыре составных наблюдения. | [Метод подсчёта](regtest.md) |

## Решения, архитектурные записи и проверенные слои

| Решение | Область | Результат приёмки |
|---|---|---|
| DEC-1 | Mode 4, обязательный cp_prev и атрибуция голого successor | Запрет голого genesis и расчёт адресата handover присутствуют в схеме и верификаторе. [Разбор](logs.md) |
| DEC-2 | Policy-only TrustedEpochAnchor, catch-up, peaks, RBF | Закрытая схема policy и четыре места применения проверены; на одной и той же эпохе есть разрыв проверки pin, на скачке теряется frontier. [Разбор](logs.md) |
| DEC-3 | Значение seq=4096, Mode 3 без изменения листа, переходы между эпохами | Нетерминальный #4096 отказан в коде; PositiveUint53 оставляет возможность структурной Mode 4b. Guard неизменного листа присутствует. Остался B1. [Разбор](logs.md) |
| DEC-4 | CastToBool для SegWit v0, sighash по позициям, CSV | Проверены шаблоны, отрицательный ноль и другие селекторы, uint32 и ошибки разбора CSV. [Статическая сверка и векторы](chain.md), [regtest](regtest.md) |
| DEC-5 | SPEC-02 §3.3, alien scripts, inert SLNK, префикс истории и курсор | Выполнены проверки наблюдателя и префиксного счётчика; расхождения авторства и пагинации B2/B3 блокируют паритет. [Разбор](chain.md) |
| DEC-6 | 0x01/0x02 всех assent, live ≤72 ч, гранты, withdrawal | Две разные автономные подписи через 0x01 и включение ward-assent через 0x02 проверены на настоящих положительных векторах. Остались асимметрия clock API и недоопределённый batch_proof. [Матрица и границы](chain.md) |
| DEC-7 | Опека, durable halt, spent authority, origin-bundles, log_seal | Проверены zero_authority, ключ закрытия, отсутствие блока на спайнах, глубина/цикл и перенос freeze. [Опека](chain.md), [отзыв log_seal](logs.md) |
| DEC-8 | Самоописывающийся 0x0c и 0x13, минимальные JSON | Сверены формат 78 B, исход Bₖ при aborted_rec_invalid, Profile W T_offer, mempool/txindex и исторический 0x10. Для восстановления по двум JSON в сценарии доступны публичные txid якорей. [Разбор](recovery.md), [наблюдения](regtest.md) |
| DEC-9 | 16 схем, Gatekeeper, SPV, сессии, федерация, наблюдатель | Проверены лимиты конвертов, регистрационные пины, поля journal и девять групп RPC-изменений. Есть B4 и отдельные расхождения порядка проверки и документации. [Разбор](recovery.md) |
| DEC-10 | Нормативное дерево, NDJSON, мутации, релиз, сайт, ADR | Дайджесты воспроизводимы; фактический non-draft гейт отказал при отсутствии манифеста. Остались B5 и несоответствие архивных HTML. [Гейт и 38 ADR](release.md), [архивы](site.md) |

**Поимённый статус всех 38 ADR** с привязкой к строке индекса, документу решения и проверенному нормативному тезису находится в [матрице ADR-001…038](release.md#реестр-архитектурных-решений). Индекс ведёт на 38 различных документов; проверена 281 локальная ссылка по пути. В [реестре FIX-01…40](fixes.md) каждый номер имеет источник и результат либо указанную границу атрибуции. На теге не установлено соответствие «40/40 исправлено».

Линтер сопоставляет конкретные представления одного требования, в частности SSHSIG, URI, закрытие схем, внутренние домены и предикаты действий. Он не выполняет формальную проверку эквивалентности всей прозы с кодом. Именно семантические расхождения B1–B5 остаются видимыми при успешном результате SL-ARCH-010. [SPEC-00:111](../../spec/SPEC-00-architecture.md#L111), [speclint:1840](../../tools/speclint.py#L1840).

### Статус ADR-001…038

Статус относится к проверенному положению ADR. Ссылки в [подробной матрице](release.md#реестр-архитектурных-решений) ведут также на соответствующие строки индекса и нормативного источника.

| ADR | Статус приёмки |
|---|---|
| [ADR-001](../../decisions/ADR-001-namecoin-utxo-ledger-and-multichain.md#L29) | Тезис согласован |
| [ADR-002](../../decisions/ADR-002-institutional-neutrality-and-no-global-ca.md#L28) | Тезис согласован |
| [ADR-003](../../decisions/ADR-003-three-valued-verdicts-and-fast-halt-asymmetry.md#L27) | Тезис согласован |
| [ADR-004](../../decisions/ADR-004-utxo-seals-and-typed-opreturn-actions.md#L26) | Тезис согласован |
| [ADR-005](../../decisions/ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md#L28) | Тезис согласован |
| [ADR-006](../../decisions/ADR-006-forward-only-reserved-opcodes-and-chain-brackets.md#L27) | Частично. Классификация alien script подтверждена в наблюдателе. Строгий разбор чужого исторического значения на SPV-пути нарушает сквозной паритет (Blocker). [История имени](chain.md) |
| [ADR-007](../../decisions/ADR-007-availability-only-transport-and-ssrf-safe-locators.md#L28) | Частично. Запрос URI при отсутствии пути описан иначе, чем его принимают схема и парсер (Low). [Грамматика query](recovery.md) |
| [ADR-008](../../decisions/ADR-008-salted-sha256-disclosure-vs-zk-in-core-v1.md#L26) | Тезис согласован |
| [ADR-009](../../decisions/ADR-009-restricted-jcs-canonical-wire-encoding.md#L27) | Тезис согласован |
| [ADR-010](../../decisions/ADR-010-three-object-hashes-and-closed-json-schemas.md#L26) | Частично. Три хеша и новые лимиты конвертов согласованы. Публичная проверка страницы Tier-2 применяет 1 MiB вместо 4 MiB (Blocker). [Лимит страницы](recovery.md) |
| [ADR-011](../../decisions/ADR-011-four-core-mti-algorithms-and-webauthn-module.md#L28) | Тезис согласован |
| [ADR-012](../../decisions/ADR-012-strict-key-role-separation-and-bip340-authority.md#L27) | Тезис согласован |
| [ADR-013](../../decisions/ADR-013-portable-three-stage-wire-pipeline.md#L26) | Частично. Последовательность этапов отражена в ADR. Предварительный предел при ожидаемом типе Tier-2 даёт преждевременный WIRE_SIZE (Blocker). [Вызовы wire validator](recovery.md) |
| [ADR-014](../../decisions/ADR-014-ten-normative-ssot-registries-and-core-isolation.md#L27) | Правило приоритета и состав реестров согласованы. Обнаружены нарушения сквозной синхронизации в других ADR, в частности по реестровому лимиту Tier-2. [Реестр и его применение](recovery.md) |
| [ADR-015](../../decisions/ADR-015-seven-predicate-algebra-and-mechanical-effect-safety.md#L28) | Тезис согласован |
| [ADR-016](../../decisions/ADR-016-sparse-masked-salted-merkle-and-unified-set-head.md#L28) | Тезис согласован |
| [ADR-017](../../decisions/ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md#L27) | Частично. Бюджет 520 B подтверждён. Исторические байты и итоговая проверка последнего owner-authored значения обрабатываются по-разному в зависимости от уровня и пагинации (Blocker). [История имени](chain.md) |
| [ADR-018](../../decisions/ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md#L27) | Тезис согласован |
| [ADR-019](../../decisions/ADR-019-guardianship-in-core-and-one-way-capacity.md#L26) | Тезис согласован |
| [ADR-020](../../decisions/ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md#L28) | Тезис согласован |
| [ADR-021](../../decisions/ADR-021-self-describing-0x13-and-0x0c-recovery.md#L29) | Тезис согласован |
| [ADR-022](../../decisions/ADR-022-statement-model-foreign-devices-and-salted-profiles.md#L28) | Тезис согласован |
| [ADR-023](../../decisions/ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md#L27) | Тезис согласован |
| [ADR-024](../../decisions/ADR-024-separate-attestation-types-and-evidentiary-rulings.md#L27) | Тезис согласован |
| [ADR-025](../../decisions/ADR-025-script-derived-termination-and-ward-assent-anchoring.md#L25) | Частично. Симметричный anchor подтверждён. Самостоятельный публичный вызов assent применяет историческое время в live-режиме (High). [Проверка ассентов](chain.md) |
| [ADR-026](../../decisions/ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md#L27) | Частично. Формула Mode 3 после handover расходится с кодом (Blocker). Catch-up теряет peaks; cold walk может закончиться до подтверждения policy pin (High). Есть ошибочная метка решения (Low). [Проверка журнала](logs.md) |
| [ADR-027](../../decisions/ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md#L28) | Частично. Для Tier-2 установлены расхождения при парсинге, пагинации и выборе лимита 4 MiB (Blocker). Профильные пределы названы пределами консенсуса Namecoin (Medium). [История](chain.md), [размеры](recovery.md) |
| [ADR-028](../../decisions/ADR-028-content-agnostic-releases-fsverity-and-gatekeeper-veto.md#L27) | Частично. Строгое сравнение gossip подтверждено. Сохранение состояния при пропусках затрагивает используемый Gatekeeper путь checkpoint (High). Положительное наблюдение о потере peaks собрано на общем верификаторе. [Catch-up и четыре вызывающих пути](logs.md) |
| [ADR-029](../../decisions/ADR-029-depth-2-delegation-row-coins-and-r85-r86-pools.md#L27) | Тезис согласован |
| [ADR-030](../../decisions/ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md#L28) | Частично. Для window_only нормативный алгоритм не описывает отказ за отдельный batch_proof, который уже выдаёт эталон (Medium). [Область grant](chain.md) |
| [ADR-031](../../decisions/ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md#L27) | Частично. Формат журнала и привязка к цепи подтверждены. Запись log-head после скачка не сохраняет вычислимые peaks (High). [Наблюдение после seq 2 → 4](logs.md) |
| [ADR-032](../../decisions/ADR-032-four-proof-service-migration-and-receipt-key-parity.md#L27) | Тезис согласован |
| [ADR-033](../../decisions/ADR-033-federated-screening-contour-a-and-bearer-sessions.md#L26) | Частично. Доказана проверка config_sha256, но при extend backing grant проверяется раньше уже закреплённого opener (High). [Порядок вызовов](recovery.md) |
| [ADR-034](../../decisions/ADR-034-five-optional-modules-and-exploratory-draft-profiles.md#L27) | Тезис согласован |
| [ADR-035](../../decisions/ADR-035-bounded-stateless-walk-ceilings-without-compaction.md#L27) | Частично. Guard доверенного якоря и сохранение peaks при продолжении требуют доработки (High). Формулировки расходятся на точном пределе 16 384 записей (Low). [Якорь](logs.md), [граница префикса](chain.md) |
| [ADR-036](../../decisions/ADR-036-canonical-device-key-specs-and-local-time-constants.md#L27) | Тезис согласован |
| [ADR-037](../../decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md#L27) | Частично. Целевая планка dual-impl подтверждена. Переносимый контракт результата расходится со схемой матрицы и эталонными байтами (Blocker). [Фактические строки](release-gate.log) |
| [ADR-038](../../decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md#L27) | Частично. Пять исторических HTML расходятся с файлами исходных релизов (High). Изоляция Python игнорирует фиксированные seed (Low). [Сверка архивов](site.md), [эксперимент](hashseed.log) |

## Воспроизведённые проверки

| Проверка | Наблюдение |
|---|---|
| Full / vectors-only с обязательной JSON Schema | Оба процесса завершились с кодом 0. По 11 нормативных документов, 123 rule ID, 39 типов, 90/90 кодов, 15+1 схем, 367 crypto/logic, 2 580 verifier и 16 826 schema checks. Python meta-tests — 10/10 в полном запуске, 0/10 в vectors-only. [Full](speclint-full.log), [vectors-only](speclint-vectors-only.log) |
| Канонический NDJSON | cmp вернул 0. Оба файла по 424 757 B, 2 857 строк, SHA-256 `82ca338f075bd27bc6bea9a7379d6749992d9c061918e27834e1da04ae145c87`. В ветке оставлена одна [побайтовая копия](canonical.ndjson). |
| seallink_ref и nc_rpc_adapter | Оба self-test завершились с кодом 0. [ref](ref.log), [adapter](adapter.log) |
| Генераторы | В отдельном чистом клоне девять JSON пересозданы с фактически установленными PYTHONHASHSEED=1 и =42. По обоим запускам git diff --exit-code = 0, списки SHA-256 равны. [Лог и девять хешей](generator.log) |
| Полный локальный strict-semantic mutation audit | 4 986/4 986 (100%). Verifier 3 596/3 596, ref 1 223/1 223, adapter 167/167. Ни одного исключения, таймаута или выжившего мутанта. Все четыре оператора учтены; у adapter отсутствуют сайты wrong-code. [Лог](mutations-full.log), [результаты и пороги](mutations-full.json) |
| Локальный vectors-only mutation audit | verifier 2 973/3 596 (82,7%), ref 516/1 223 (42,2%). Исключения: 0 и 22 соответственно. Строго семантические результаты всех восьми пар цель/оператор и агрегаты проходят floor.json, таймаутов 0. [Лог](mutations-vectors-only.log), [таблица по операторам](mutations-vectors-only.json) |
| Физическая согласованность | Независимый обход 636 положительных снимков: 0 убываний на 6 834 соседних парах MTP, 0 нарушений временного порядка на 7 385 сравнениях, 0 разногласий в обоих направлениях между входом и указателем расхода. Четыре внешних prevout и две отсутствующие транзакции-spender в сравнения не входят. [Результат](physical.log), [метод](physical.py) |
| Бандл | Две независимые сборки дали 1 425 974 B, SHA-256 `91a5ad385e17183cf82d1fef684407c5bbfea63fb23ad7fa2386da83743b553a`. [Лог](bundle.log) |
| Подписанный сайт | Команда с --archive-tags auto и --verify-signers создала 831 файл. 58/58 ответов сайта совпали с этой локальной сборкой. Отдельное сравнение с оригиналами релизов обнаружило пять архивных расхождений. Все запрошенные адреса решений и схем проверены. [Endpoint, статус, SHA и происхождение](site.md) |
| Регрессионный корпус nc28.0 | В теге проверены оба SHA256SUMS, 21/21 записей artifact_sha256 и 19/19 action bytes по сырым транзакциям. Diff поддерева conformance/p2a-regtest против draft.19 пуст. [Лог](regtest-evidence.log), [трассы](regtest.md) |
| Новые девять трасс на двух локальных узлах nc28.0 | Код 0, высота 1320, время 1 571,69 с. 108 именованных результатов и четыре дополнительных проверки семантически совпали с релизом. Свежие исходные транзакции подтвердили 19/19 action bytes, размеры 78/82 B и P2A 239/240 sat. Отдельная пара узлов побайтово воспроизвела опубликованный P2A control. [Сравнение и условия запуска](regtest.md), [свежие данные](regtest-live.json), [SPV](regtest-live-spv.json) |
| Четыре класса AST | Перечислитель выделил оба кода тернарного выражения, динамический REFUSE, булевы Assign и AnnAssign и независимую часть составного условия. Тот же контроль проверяет исключение защищённого разыменования. [Прямое наблюдение](ast-sites.log) |

## Dry-run заморозки

Оба workflow проверены извлечёнными из тега блоками команд. Во время симуляции не создавались Git-теги и не выполнялась публикация. При подстановке RC заданный исходник всё ещё декларирует draft.20. Поэтому отдельно запускалась проверка манифеста, до которой полный выпуск в таком виде не дошёл бы.

| Значение TAG | Версии SPEC/schema | Независимо исполненный шаг Go/Rust |
|---|---|---|
| v1.0.0-draft.20 | 0 | 0, предусмотренное исключение для draft.N |
| v1.0.0-rc1 | 1, версия отличается | 1, отсутствует conformance/independent-verification.json |
| v1.0.0-rc.1 | 1, версия отличается | 1, отсутствует тот же манифест |
| v1.0.0-beta.1 | 1, версия отличается | 1, отсутствует тот же манифест |
| v1.0.0 | 1, версия отличается | 1, отсутствует тот же манифест |

Независимый расчёт по Git blobs дал 68 файлов и `normative_tree_sha256=e54126a4971dd90d70254e125cd8b5ec2e1379c244c20f29782a1103ff5e77fe`. Собственный манифест гейта в этот набор не входит. Python SHA считается по фактическому потоку и сравнивается с записями Go и Rust; отдельное верхнеуровневое поле `python.canonical_ndjson_sha256` шаги не читают. Успешную независимую реализацию этот аудит не удостоверяет. [Вывод обоих workflow](release-gate.log), [код симуляции](check_release.py).

## Условие повторной приёмки

Сначала согласовать правила B1–B5 и внести в переносимый корпус проверки, различающие расходящиеся исходы. После изменения нормативных файлов и векторов заново сформировать три NDJSON и манифест для новой ревизии. Текущие суммы фиксируют проверенный draft.20 и не могут удостоверять изменённый RC. Устойчивость локальных журналов, происхождение архивов и замечания High имеют отдельные проверяемые критерии в профильных отчётах.

## Перепроверка результатов мутаций

Полный аудит, переносимый аудит и повторная проверка ref завершились с кодом 0. У всех 1 223 сайтов ref на macOS arm64 получились одинаковые классификации на Python 3.12.13 и 3.13.18. Из 22 исключений семь пришлись на boundary и 15 на refusal-return. Остальные 685 необнаруженных мутаций ref вернули survived. Это исключения в изменённых копиях программы; базовые проверки успешно прошли до мутаций. [Повтор на 3.12](mutations-ref-python312.log), [исходные сводки](mutations-vectors-only.log).

В качестве внешней контрольной точки GitHub показывает успешные 20/20 заданий Release и 17/17 заданий CI для e28f381. Числители семантических срабатываний выше взяты из локальных запусков. [Идентификаторы заданий GitHub](published-ci.json).

## Команды повторного прогона

Из корня ветки приёмки. Локально использовались CPython 3.13.18 для speclint и мутаций и зависимости из хешированного tools/requirements-ci.txt. Опубликованный GitHub workflow запрашивает Python 3.12. Для site и проверок истории нужен клон со всеми тегами.

```sh
set -eu
run=$(mktemp -d)
python3.13 -m venv "$run/venv"
py="$run/venv/bin/python"
"$py" -I -m pip install --require-hashes -r tools/requirements-ci.txt
"$py" -I tools/speclint.py --require-jsonschema --emit-ndjson "$run/full.ndjson"
"$py" -I tools/speclint.py --require-jsonschema --vectors-only --emit-ndjson "$run/vo.ndjson"
cmp "$run/full.ndjson" "$run/vo.ndjson"
"$py" -I tools/seallink_ref.py
"$py" -I tools/nc_rpc_adapter.py
"$py" -I tools/build_bundle.py --version v1.0.0-draft.20 --check
"$py" -I tools/build_site.py --version v1.0.0-draft.20 --archive-tags auto \
  --verify-signers ALLOWED_SIGNERS --out "$run/site"
"$py" -I audit-artifacts/draft20-standards-review/check_release.py "$run/full.ndjson"
"$py" -I tools/mutation_audit.py --target all --mode all --strict-semantic \
  --workers 8 --min-kill-pct 100 --json-out "$run/mutation-full.json"
"$py" -I tools/mutation_audit.py --target all --mode all --strict-semantic \
  --workers 8 --vectors-only --json-out "$run/mutation-vo.json"
"$py" -I audit-artifacts/draft20-standards-review/summarize_mutations.py \
  "$run/mutation-full.json" "$run/mutation-vo.json"
git clone --quiet --local --branch v1.0.0-draft.20 . "$run/generation"
(
  cd "$run/generation"
  for seed in 1 42; do
    PYTHONHASHSEED=$seed "$py" tools/gen_vectors.py
    git diff --exit-code -- vectors/
    shasum -a 256 vectors/*.json > "$run/seed-$seed.sha"
  done
  cmp "$run/seed-1.sha" "$run/seed-42.sha"
)
```

Команды для двух узлов, проверки подписей, HTTP и исходных архивов приведены в [трассах](regtest.md) и [проверке сайта](site.md).
