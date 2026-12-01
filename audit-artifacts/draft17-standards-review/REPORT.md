# SealLink `v1.0.0-draft.17` — независимая инженерная и стандартизационная приёмка перед `v1.0.0-rc1`

> **Вердикт: NO-GO на заморозку `v1.0.0-rc1` на коммите `42cffe8`. Блокеров: 0.**
>
> Пять блокеров ревью draft.16 (B1–B5) в своих сценариях закрыты; H1, H2, M1, L1, L2 закрыты, M2 закрыт частично.
> Тег rc1 сдерживают три находки уровня **High**. Все три исправляются локально, без перепроектирования.
> Две из них — нормативные самопротиворечия draft.17, по правилу [`SL-ARCH-010`][s00-110] это делает релиз «defective»:
> - **H-1.** Формула chain-bound `c(0)` из `SPEC-06` не воспроизводит опубликованный вектор.
> - **H-2.** Новое строгое правило Witness Profile W в `SPEC-02 §5.1` расходится с эталоном по вердикту (ADMIT против `CHAIN_TX_CONSTRUCTION`).
> - **H-3.** Остаток B4: при цепочке из двух реоргов метка удаления множества теряется. Это нарушает инвариант [`SPEC-03:150`][s03-150].
>
> После исправления H-1…H-3, добавления векторов и повторного прогона гейтов — **GO**. Medium и Low допустимо закрыть как errata до rc1 или явно перенести.
>
> **Дополнение — живая проверка на Namecoin Core v28.0 (§7).** Вердикт и классификация не меняются, новых замечаний нет. Проверка выполнена на синхронизированном архивном узле mainnet и на одноразовых regtest-узлах:
> - все 8 трасс вживую — PASS;
> - `0x13` и `0x0B` внутри `OP_NAME_UPDATE` разобраны из сырых байтов декодером Core и независимо;
> - консенсусный паритет Tier-2 с mainnet подтверждён на тысячах настоящих заголовков.
>
> L-1 подтверждён вживую, M-1 получил подтверждение на реальных данных mainnet. Утверждение первой версии «`namecoind` локально нет» было ошибкой — см. §3, «Границы проверенного».

**Объект.** `main` @ `42cffe8ab9d2e207ffaab8b6b9e406068df43995`, дерево `d722b48f95dd769fd5709e415096d4db0de29c70`. Ветка отчёта `audit/draft17-standards-review` от этого коммита. Она содержит только файлы в `audit-artifacts/draft17-standards-review/`; ни один существующий файл не изменён.

**Метод.**
- Гейты прогнаны на чистом `git archive` коммита, в изолированных `HOME` и `TMPDIR`.
- Каждое утверждение ниже подтверждено исполнением зонда (`probes/*.py` → `observations.json`) или цитатой с номером строки.
- Эталонный код — объект проверки, а не оракул. Оракулы:
  - текст `spec/`, `profiles/`, `registry/`;
  - независимые пересчёты: хэши, RFC 9162, CBOR, I-JSON, разбор сырых транзакций, PoW и медианы Core по настоящим заголовкам mainnet;
  - системный OpenSSH.
- §1–§6 — офлайн: ничего не отправлялось в сеть, узлы не использовались. Живое дополнение (§7) обращалось к локальному узлу Namecoin Core v28.0 mainnet только по RPC и только методами чтения; транзакции создавались лишь на одноразовых regtest-узлах.

**Шкала влияния.**
- **Blocker** — нарушено защитное свойство Core, либо контракт нельзя реализовать совместимо ни по прозе, ни по векторам. Исправление требует перепроектирования или смены проводного формата после заморозки.
- **High** — блокирует тег до исправления, но исправление локальное. Сюда относятся:
  - самопротиворечие нормативного байтового контракта;
  - расхождение вердикта ADMIT/REFUSE между прозой и эталоном;
  - остаток бывшего блокера, нарушающий явный нормативный инвариант.
- **Medium** — расхождение точных кодов или порядка проверок, либо дефект опционального модуля с ограниченным воздействием.
- **Low** — редакционные недочёты, недочёты харнесса или доказательной базы; на вердикты не влияют.

---

## 1. Закрытие замечаний ревью draft.16

| ID | Требование приёмки | Статус | Доказательство (ключ в `observations.json`) |
|---|---|---|---|
| **B1** | `("book\|volume","pages")` и `("book","volume\|pages")` не склеиваются (admission, settlement, replay, bearer) | **Закрыт** на всех проводных путях. Остатки — Low (L-5, L-6) | `quotas_budget.b1_admission`, `b1_lifecycle`, `b1_partial_exhaustion`, `b1_bearer`, `b1_row_accounts`, `b1_seconds_window` |
| **B2** | После `replay_persisted_entries` с внешним свидетелем `chain_scope` сохраняется; чужая сеть или отсутствие привязки отклоняются без записей | **Закрыт** (поведение). Сама формула `c(0)` описана противоречиво — см. **H-1** | `journal_wire.b2_restart` |
| **B3** | `checkpoint_state_id` инвариантен на 1, 2 и 3 потомках после замены комиссии `T_1`; подмена `batch_root`/`denials_root` на том же `seq` выявляется | **Закрыт** | `reorg_b3_b4.b3_hash`, `b3_same_seq`, `b3_walk`, `b3_jump`, `b3_substitute`, `b3_fraud_4c` |
| **B4** | `removed_sets` переносится через реорг; `manifest-head` записывается согласованно | Сценарий draft.16 **закрыт**; новый остаток — **H-3** | `reorg_b3_b4.b4_d16_witness`, `b4_reorg`, `b4_login`, `b4_replay` |
| **B5** | Полное окно `recent_11_times` = `min(h+1,11)`; короткая медиана Core у генезиса | **Закрыт** | `spv.b5_mtp_context`, `spv.mainnet_fixture` |
| **H1** | Нет одностраничного генезис-режима вне regtest; `expected_cursor`, FIRSTUPDATE на 1-й странице, `NAME_EXPIRED` на tip | **Закрыт.** Остатки — **M-1**, **M-2** | `spv.nonregtest_genesis_mode`, `spv.continuation`, `spv.regtest_trace07`, `spv.h1_work_semantics` |
| **H2** | Кумулятивный бюджет `0x14` (16 384) не сбрасывается между хопами | **Закрыт**. Остаток — Low (L-7) | `quotas_budget.h2_budget_trace`, `h2_budget_cutoff`, `h2_fresh_meter_callgraph` |
| **M1** | Метка аватара `client_data_hex` на Core-карточке не включает `webauthn-fido2` | **Закрыт** | `codes_notes.m1_avatar_labels` |
| **M2** | Согласованные коды отказа для named recipient | **Частично.** Остаток — **M-3** | `codes_notes.m2_named_recipient_codes` |
| **L1** | `"stage" \| "activate"` в `vectors/RUNNERS.md` | **Закрыт** (мелочь: enum в runner-contract, L-10) | `codes_notes.l1_migration_modes` |
| **L2** | `vectors/RUNNERS.md` и `conformance/schemas/chainview.schema.json` публикуются локальной сборкой сайта | **Закрыт** | `gates/site-files.txt` |

### Подробности по закрытым пунктам

**B1.** Свидетель draft.16: два `seallink/count` с `max "1"` на одном `mail/read`.
- **Admission.** Порознь, вместе и в паре с контрольной квотой — ADMIT. Возникают две отдельные строки резервации и два счётчика `own:`. Ключи — кортежи ([`seallink_verifier.py:10718-10760`][v-10718]; материализация в журнале — [`:1327-1331`][v-1327]).
- **Settlement.** Подписанная квитанция через `commit_result` даёт две строки.
- **Replay.** После replay счётчики и watermarks равны исходным, `pos` = 3, continuity = `None`.
- **Исчерпание.** Повторный вызов отклоняется `QUOTA_EXCEEDED` без записей.
- **Контроль.** При квотах A=2/B=2 второй вызов проходит. Склеенный счётчик отказал бы здесь.
- **Bearer.** Сессия с квотами {A,B} даёт 4 различных дебета: `session` A/B и `own` A/B. Row-аккаунты глубины 2 дают 8 различных счётчиков.

**B2.** Журнал, привязанный к `("main", genesis)`, с одной nonce:
- Replay с внешним свидетелем: `chain_scope = ("main", …)`, continuity `None`, nonce и commitment совпадают.
- Чужой scope от вызывающего: `JOURNAL_LOST`, применено 0 записей. Причина — `prev_commitment` первой записи не совпадает с chain-bound `c(0)`.
- Свидетель с чужой сетью: `JOURNAL_LOST`, затем `append` даёт `JOURNAL_FENCED`.
- Конфликт scope и свидетеля: `JOURNAL_LOST`.
- Без привязки, ровно форма вызова из draft.16: `chain_scope=None`, `JOURNAL_LOST`; `bind_chain` даёт `CHAIN_MISMATCH`; `append` бросает `JOURNAL_LOST`.
- На уровне верификатора: `Tier1Verifier()._check_journal` → `None`; regtest-верификатор → `CHAIN_MISMATCH`.

Замечание по defence-in-depth, без уровня. Если неудачный replay шёл с чужим scope и без живого объекта-свидетеля, низкоуровневый `FencedJournal.append()` сам continuity не проверяет и запись принимает. Защиту обеспечивает обязательный `_check_journal()` перед каждой записью верификатора ([`:1713-1719`][v-1713]).

**B3.** Независимый пересчёт (payload без `prev_log_outpoint` → JCS → SHA-256; собственная реализация RFC 9162 MTH над `C_i`) совпал с [`seallink_ref.py:149-152`][r-149].
- `prev_checkpoint_id` равен `state_id` предшественника ([`SPEC-05:160`][s05-160]).
- После замены `T_1` (`T_2'`, `T_3'` вынужденно новые) `state_id` равен на seq 1, 2 и 3. `object_id` меняется на seq 2 и 3.
- Контроль: старая object-id-связка draft.16 ломается на seq 3, так что зонд регрессию поймает.
- Верификатор при голове на seq k = 1, 2, 3 и реорге на RBF-цепь: ADMIT, 0 closures, голова переезжает на новый txid с тем же `checkpoint_state_id` (k3: `2df5bf5c…`). После replay головы журнала совпадают.
- Подмена только `batch_root` или только `denials_root` на seq 2 и 3, при полном реорге и при реорге последнего блока (8 прогонов): `LOG_COMPROMISED` и ровно одна запись `closure`. Последующая честная замена — `LOG_COMPROMISED` без записей.
- Прыжок после реорга: с доказательством включения — ADMIT; без него — `CHAIN_FRAME_INVALID` без записей.

**B5 / H1.** Настоящие заголовки mainnet 0–12, 4999, 5000 (`fixtures/namecoin-mainnet-headers.json`) перед использованием независимо перепроверены:
- double-SHA256 и связность заголовков;
- генезис равен `SPEC-02:48`;
- PoW ≤ target;
- `mediantime` равен `GetMedianTimePast` Core;
- приращения chainwork равны `GetBlockProof`.

Результаты:
- Checkpoint h=10 с 11 временами — ADMIT; обе медианы равны `mediantime` Core. С 1, 10 или 12 временами — `TICKET_PROOF_INVALID`. Ровно этот вход (1 время) в draft.16 давал ADMIT.
- h=5: 6 времён — ADMIT, окна 6…11 Core-точные; 5 или 7 — отказ.
- Окно с медианой, равной `t11`, отклоняется: медиана реально применяется.
- `main` без checkpoint — отказ, в том числе при заданной `minimum_chainwork`; без `current_time` — отказ ([`:9277-9279`][v-9277]).
- Две страницы, связанные через `next_header_checkpoint`/`next_cursor`, эквивалентны одной. Подменённый или отсутствующий курсор — отказ.
- Страница 1 без FIRSTUPDATE — отказ. Tip 690 — ADMIT, tip 691 — `NAME_EXPIRED`: последнее обновление на 661, `D = 30`; после реального заголовка 661 Trace-07 дописаны синтетические regtest-заголовки.

**H2.** Свидетель draft.16 (`d14-b07-log-handover-2hop-iterative-admit`): один объект-счётчик. Первый обход идёт 16384 → 16382, второй 16382 → 16381. При лимите 2 (каждый обход по отдельности укладывается, сумма — нет) — `CHAIN_FRAME_INVALID`; при лимите 3 — ADMIT.

**M1.** 11 допустимых схемой меток (`client_data_hex`, `authenticator_data_hex`, `sigs`, `alg`, `presence`, `uv`, …) принимаются как Core-only. Настоящие FIDO2-конструкции без модуля по-прежнему дают `ACTION_UNSUPPORTED` ([`:491-529`][v-491]).

---

## 2. Оставшиеся замечания

### Blocker — нет

### High

#### H-1. Chain-bound `c(0)` определён тремя несовместимыми способами; нормативный текст не воспроизводит вектор

| Источник | Определение | Совпадает с вектором `journal_commit_vectors.c0` |
|---|---|---|
| [`SPEC-06:199`][s06-199] (нормативно) | `H_tag("seallink-journal/1", jid ‖ UTF8(network) ‖ 0x00 ‖ genesis)` → `5fed19ca…` | **нет** |
| [`seallink_ref.py:162-171`][r-162] (эталон) | `H_tag("seallink-journal/1", jid ‖ genesis ‖ UTF8(network))` → `9131232c…` | да |
| [`RUNNERS.md:70`][run-70], [`:210`][run-210]; [`CHANGELOG.md:16`][cl-16] | `SHA256("seallink/journal-init/v1" ‖ jid ‖ network ‖ genesis)` → `07d0ad0c…` | **нет** |

- **Вектор:** [`wire-jcs-and-hashes.json:1127`][w-1127], `c0 = 9131232c0207…31018d`. Обе следующие опубликованные ступени `c(n)` воспроизводятся только с эталонным `c(0)`.
- **Сценарий.** Clean-room реализация по `SPEC-06` или по `RUNNERS.md` проваливает `journal_commit_vectors`. Тот же `c(0)` входит во внешний CAS-свидетель и в `source_journal_commitment` миграций.
- **Риск безопасности** отсутствует: все три варианта инъективны.
- **Ремонт.** Привести `SPEC-06:199`, `RUNNERS.md:70/210` и CHANGELOG к форме эталона и векторов. Эта форма уже прошла живой nc28.0-прогон.
- **Свидетель:** `journal_wire.c0_definitions`.

#### H-2. Witness Profile W: новое строгое правило прозы расходится с эталоном по вердикту

- **Проза.** [`SPEC-02:192`][s02-192] появилась в draft.17; в `5a33f31` этой фразы нет. Она требует: каждый элемент `witness[:-1]`, кроме `""` и `"01"`, **MUST** разбираться как строгая BIP-66 DER-подпись с `0x01`, иначе «`CHAIN_TX_CONSTRUCTION` on any non-DER item».
- **Код.** [`seallink_verifier.py:2294-2309`][v-2294] не изменился с draft.16. Он отклоняет только элементы, начинающиеся с `0x30`, а прочие не-DER элементы молча пропускает.
- **Сценарий.** В базовой фикстуре invocation linkage-выход перенаправлен на P2WSH 2-of-2, и в witness якорной транзакции добавлен один лишний элемент:

  | Лишний элемент | Эталон (`admit_and_reserve`) | Требование прозы |
  |---|---|---|
  | `"02"` | **ADMIT**, 2 записи | `CHAIN_TX_CONSTRUCTION` |
  | 32-байтный прообраз | **ADMIT** | `CHAIN_TX_CONSTRUCTION` |
  | DER с sighash `0x02` (контроль) | `CHAIN_TX_CONSTRUCTION`, 0 записей | `CHAIN_TX_CONSTRUCTION` |

  Реалистичный случай — финансирующий P2WSH-вход с hashlock кошелька. Две конформные реализации разойдутся по вердикту на одних и тех же данных цепи. Векторов на это нет.
- **Ремонт.** Выбрать одно поведение и закрепить векторами.
  - Строгое: код как проза, плюс исключения для шаблонов `ScriptPolicy`.
  - Либо ослабить прозу: «как минимум одна DER-подпись `SIGHASH_ALL`; прочие не-DER элементы игнорируются; любой элемент `0x30…` обязан быть валидным DER с `0x01`».
- **Свидетель:** `journal_wire.witness_w`.

#### H-3. Остаток B4: метка удаления теряется после двух реоргов; вердикт зависит от порядка наблюдения

- **Проза.** [`SPEC-03:149-150`][s03-149]: метка «durable»; повторное введение требует строго большего `seq`; «a reorg can NEVER drop removal marks or resurrect a removed set at `seq <= removed_seq`».
- **Код** ([`seallink_verifier.py:3528-3536`][v-3528]):
  - `for sk in cur_sets: new_removed.pop(sk, None)` стирает метку, как только множество снова присутствует. Это происходит после проверки «`seq` > метки» ([`:3502-3504`][v-3502]).
  - Если якорь этого повторного введения затем орфанится, `prev_active = False` ([`:3505-3514`][v-3505]). Пер-множественный watermark к нему не применяется, а метки уже нет.
- **Сценарий** (`reorg_b3_b4.b4_reorg`):
  1. U0: `auth=3`.
  2. U1 удаляет `auth`, метка `{auth:3}`.
  3. Реорг на U1b без `auth` — метка сохраняется (draft.16-случай исправлен).
  4. Далее финальная цепь C = U0 → U1c, где U1c возвращает `auth` с seq 3. Исход зависит от истории наблюдения:

  | Верификатор | Наблюдал | Вердикт на C | `removed_sets` |
  |---|---|---|---|
  | X | 1→2→3→C | **`MANIFEST_ROLLBACK`** | `{auth:3}` |
  | Y | 1→2→3→D (U1d, `auth=4`, метка стёрта)→C | **ADMIT**, `sets.auth=3` | `{}` |

  Удалённое множество воскресает с seq ≤ removed_seq.
- **Предусловия:** реорг и конкурирующие owner-подписанные обновления на разных ветках.
- **Ремонт** — одна строка в эталоне плюс вектор: метки только монотонны. Повторное введение с большим seq проходит существующую проверку и метку не стирает. Проза менять не требуется.

### Medium

#### M-1. Tier-2: «header-only» страница 1 принимается вопреки профилю, и ADMIT возвращает непроверенную политику владельца

- **Профиль:** [`PROFILE-artifact-v1:57`][pa-57] и [`:62`][pa-62]: на странице 1 (`expected_cursor == null`) пустой `updates[]` **MUST** давать `TICKET_PROOF_INVALID`.
- **Схема:** [`profile-artifact.schema.json:177-189`][sch-177] явно разрешает такую страницу (`has_more: true`, `updates: []`).
- **Код:** [`seallink_verifier.py:9386-9393`][v-9386] не проверяет `len(updates) ≥ 1`.
- **Векторы.** Три ADMIT-вектора используют именно эту форму:
  - `d14-b08-tier2-bridging-next-header-checkpoint-admit`;
  - `d14-b08-tier2-height0-matching-pinned-genesis-admit`;
  - `d17-dec5-tier2-short-mtp-nc28-gt-median-admit`.

  Это противоречие проза ↔ схема/векторы (`SL-ARCH-010`).
- **Сценарий.** Реальная `page_1` из Trace-07 с `updates=[]` и посторонней `expected_owner_policy` (генератор G) даёт ADMIT. В результате `final_owner_policy = G`, 0 проверенных обновлений, без `next_cursor` и без проверки истечения ([`:9566-9573`][v-9566]). Потребитель, принявший ADMIT за доказательство владения, обманут.
- **Внутри протокола** такого потребителя нет: `verify_artifact_ticket` эту функцию не вызывает.
- **Ремонт.**
  - Либо отказывать по прозе.
  - Либо узаконить «pre-registration header bridging» в прозе. Тогда результат должен быть отдельным исходом без `final_owner_policy`.
- **Живые данные mainnet (§7.4)** показывают, что выбор между вариантами ремонта не косметический:
  - по прозе checkpoint должен лежать не дальше ~280–410 блоков до FIRSTUPDATE, то есть в пределах одной страницы в 1 MiB;
  - с checkpoint за 1000 блоков до регистрации `u/jonaldomo` и `d/jk1` эталон принимает 3 header-only страницы без курсора, и каждый ADMIT возвращает непроверенную `expected_owner_policy`;
  - строгий отказ по прозе требует checkpoint у каждой регистрации (ср. L-2), а узаконивание моста требует отдельного неавторитетного исхода.

#### M-2. Tier-2: обязательный checkpoint может быть генезисом, а `minimum_chainwork` — только постраничный

- **Профиль.** [`PROFILE-artifact-v1:53`][pa-53] и [`:55`][pa-55]: `trusted_checkpoint` безусловно обязателен на `main`, но высота 0 разрешена. `minimum_chainwork` суммируется только по `headers[]` страницы ([`:9359`][v-9359]) и не переносится в `next_header_checkpoint` ([`:9363-9369`][v-9363]).
- **Наблюдение.** Кумулятивный порог Core (chainwork на h=2) выразить нельзя: страница 0–2 проходит, 0–1 и 1–2 отклоняются.
- **Вектор** `d16-b09-tier2-mainnet-height0-exact-work-admit` закрепляет ADMIT при checkpoint на генезисе и пороге в один блок работы.
- **Ликвидность** (draft.16 H1) обеспечена, но ценой защитного свойства, против чего прямо предупреждал H1: «do not lower minimum work». Безопасность Tier-2 целиком зависит от свежести checkpoint, а она не нормирована.
- **Ремонт.**
  - Либо нормировать свежесть checkpoint вне regtest: запрет высоты 0, привязка к релизу или к most-work синхронизатору.
  - Либо переносить накопленную работу в `next_header_checkpoint` и выдавать авторитетный результат только по достижении кумулятивного порога.
- **Модуль** опциональный (`artifact-notarization`).

#### M-3. Остаток M2: точные коды named recipient всё ещё расходятся по поверхностям и источникам

Сам свидетель draft.16 исправлен: `d16-q5-name-recipient-missing-auth-proof-refuse` в draft.16 ожидал `WIRE_SIGNATURE`, теперь `AUTH_KEY_UNPINNED`. Остались расхождения:
- **Invocation и session-open против входа (login).** Путь invocation/session-open передаёт `pin_mismatch_err="MANIFEST_MISMATCH"` ([`:10368-10369`][v-10368]). Поэтому proof на 17 шагов, подменённый sibling и неверный `set_kind` дают `MANIFEST_MISMATCH`.
  - Вход (login) в тех же случаях даёт `AUTH_KEY_UNPINNED` ([`:3703-3704`][v-3703]).
  - Реестр требует `AUTH_KEY_UNPINNED`: [`refusal-codes.json:46`][rc-46] — «set-head/Merkle proof fails verification».
- **`verify_set_entry`** ([`:3410-3411`][v-3410]) отображает всё в `MANIFEST_MISMATCH`. По [`SPEC-03:87`][s03-87] должно быть `auth → AUTH_KEY_UNPINNED`, `devices → DEVICE_UNAUTHORIZED`.
- **Подпись чужим ключом при валидной записи.** [`SPEC-06:24`][s06-24] и [`:145`][s06-145] требуют `WIRE_SIGNATURE`, а реестр и код дают `AUTH_KEY_UNPINNED`.
- Таблица соответствий, рекомендованная в draft.16, не опубликована. Векторов на мутации proof в пути invocation нет.

### Low

| ID | Замечание | Якоря / свидетель |
|---|---|---|
| **L-1** | Implementation Note `-prune=1` рекомендует развёртывание, которое не проходит нормативные проверки здоровья: в nc28.0 любое ненулевое `-prune`, включая `1`, несовместимо с `-txindex`; `txindex == true` требуется ([`SPEC-02:63`][s02-63], [`:167`][s02-167]); адаптер честно даёт `CHAIN_UNHEALTHY` ([`nc_rpc_adapter.py:664-673`][a-664]). Кроме того, в «non-normative» тексте стоит BCP 14 `SHOULD`. **Подтверждено вживую на nc28.0 (§7.2):** `-prune=1 -txindex=1` не стартует — «Error: Prune mode is incompatible with -txindex.»; `-prune=1` без `txindex` стартует, но адаптер видит `txindex=false`, и верификатор отвечает `CHAIN_UNHEALTHY` | [`SPEC-02:31`][s02-31]; `codes_notes.impl_notes`; `live/regtest-policy.json` |
| **L-2** | Implementation Note о `trusted_checkpoint` противоречит себе: «NOT server trust», но предлагает сверку `k ≥ 2` провайдеров, а это и есть доверие серверам. BIP-157-фильтры полей checkpoint не дают. Синхронизатор «от генезиса» требует most-work выбора цепи, которого этот API не даёт (см. M-2) | [`PROFILE-artifact-v1:59`][pa-59] |
| **L-3** | CBOR (ED-расширения WebAuthn): не проверяется preferred serialization bignum-тегов 2/3 (RFC 8949 §4.2.1 → §3.4.3). Принимаются `c2 41 01` («1» как bignum) и ведущий ноль, а также числовой дубль ключа `{1:…, bignum(1):…}`. Реализация, строго следующая §4.2.1, отвергнет такое утверждение (`WIRE_SIGNATURE`). Остальные 24 граничных случая CBOR — по прозе | [`SPEC-01:81`][s01-81]; [`seallink_ref.py:1272-1414`][r-1272]; `journal_wire.cbor_boundaries` |
| **L-4** | Векторы и ABI ChainView. 32 security-кейса (все REFUSE, в основном `d17-mut-*`) несут ChainView, невалидный по собственной `chainview.schema.json`; `RUNNERS.md` не говорит, валидировать ли вход. Часть кодов выводима из прозы, часть — только из эталона, что противоречит обещанию [`RUNNERS.md:8`][run-8] («without reading any reference implementation»). Явный конфликт: `d12-mut-cp-missing-block-hash-chain-unhealthy` ожидает `CRED_ANCHOR_MISSING`, а [`SPEC-05:162`][s05-162] — «missing `block_hash` refuses `CHAIN_UNHEALTHY`» | `journal_wire.vector_chainviews` |
| **L-5** | Остатки B1 в харнессе. `_normalize_qkey` ([`:834-842`][v-834]) неинъективен для строковых ключей сидов (`from_dict` [`:1037-1040`][v-1037], а также `speclint`, `gen_vectors`, проверки балансов): A и B дают одну строку; наблюдались ложный ADMIT и ложный отказ. `quota_watermarks` из-за строковых ключей JSON инъективной формы не имеет. `JournalSeed` в runner-contract ([`:2414`][rcs-2414]) нигде не используется и противоречит векторам (18 из 633 сидов). [`RUNNERS.md:70`][run-70] называет поля свидетеля `{witness_pos, witness_commitment}`, а код и векторы используют `{pos, commitment, journal_id}` | `quotas_budget.b1_residual_string_qkeys`, `b1_journal_seed_abi` |
| **L-6** | Порядок проходов settlement. [`SPEC-06:77`][s06-77] относит «zero unknown keys in `actual_quota_usage`» к Pass 0 (`WIRE_MEMBER`), до Pass 1 (`QUOTA_EXCEEDED`); код проверяет неизвестные ключи после переполнений ([`:11810-11825`][v-11810]). `{A: перерасход, C: неизвестный}` даёт `QUOTA_EXCEEDED` вместо `WIRE_MEMBER`. Вектора нет | `quotas_budget` |
| **L-7** | Остатки H2/B3. «Шаг» бюджета `0x14` в прозе не определён ([`SPEC-05:152`][s05-152]), вектора на суммирование по нескольким обходам нет. Счётчик создаётся во вложенном помощнике ([`:11443`][v-11443]) — сегодня безвредно, это единственный путь `0x14` в `admit_and_reserve`. Подмена только `batch_root` при `batch_count = 0` отсекается структурной проверкой ([`:7711`][v-7711], `CHAIN_FRAME_INVALID`, без closure) раньше ветки `LOG_COMPROMISED`; приоритет прозой не задан | `quotas_budget.h2_*`, `reorg_b3_b4.b3_substitute` |
| **L-8** | Regtest Tier-2 без checkpoint: окно MTP заполняется только из страницы (длины 1…10). Все 10 медиан на реальном Trace-07 расходятся с Core, вопреки «matching `nc28.0`… on every header» ([`PROFILE-artifact-v1:52`][pa-52]). Расхождение в строгую сторону; только regtest | `spv.regtest_trace07.regtest_full_page_no_checkpoint` |
| **L-9** | `LedgerBindingProfile` в прозе ([`SPEC-02:38`][s02-38]) и в коде ([`:1484-1497`][v-1484]) расходится: `supports_namecoin_tier2_spv` против `supports_namecoin_spv`; поля `max_name_history_entries` в профиле нет (в коде — параметр верификатора); ограничение `≤ D − 1000` записано безусловно, но regtest-профиль от него освобождён | — |
| **L-10** | Редакционное. [`PROFILE-mail-v1:107`][pm-107] ссылается на «Step 11a», которого больше нет (теперь Step 5.5). `mode` миграции в runner-contract не ограничен (`{}` на [`:409`][rcs-409], [`:1560`][rcs-1560]). CHANGELOG описывает payload `0x13` без байта `version` (71 вместо 72 B; нормативный [`SPEC-02:220-224`][s02-220] верен) | `codes_notes` |
| **L-11** | Доказательная база. Для живого `0x0B` внутри `OP_NAME_UPDATE` в `observed-traces.json` записаны только txid и вердикты, без сырых байтов, поэтому офлайн его не перепроверить: [`run_traces_regtest.py:4474`][t-4474] берёт `brk_raw`, но не сохраняет его. Для сравнения, `t_rebind_raw_hex` (`0x13`) записан и проверен. **Пробел доказательств закрыт этим аудитом (§7.1):** при живом прогоне сырые байты всех 242 принятых транзакций сохранены в `live/regtest-broadcasts.json`, а `0x0B` разобран декодером Core и независимо. В самом харнессе пробел остаётся | `journal_wire.regtest_evidence`; `live/live-regtest.json` |

---

## 3. Проверенные и подтверждённо чистые области

| Область | Что сделано | Результат |
|---|---|---|
| Гейты релиза (чистый `git archive`) | `speclint --require-jsonschema`, `nc_rpc_adapter`, `run_traces_regtest --self-check`, оба `SHA256SUMS`, `build_bundle --check`, `build_site` | **PASS** (табл. §5); после гейтов дерево не изменилось |
| Детерминизм векторов | `gen_vectors` при `PYTHONHASHSEED=1` и `42` в отдельных чистых копиях | **9/9** файлов побайтно равны друг другу и коммиту |
| `SL-ARCH-010`, счётные инварианты | 123 правила, 39 типов, 90/90 кодов, 15+1 схем, 10 реестров; 1 746 кейсов (`core` 1331, `artifact-notarization` 146, `webauthn-fido2` 71, `bearer-sessions` 70, `federated-screening` 64, `service-migration` 64) | Совпадает с заявленным и с `floor.json` |
| 80-байтный `0x13` | Независимый кодер/декодер; 3 позитива побайтно равны эталону; 7 негативов (34 B, `loc_type≠0`, `version≠1`, PUSHDATA1, 79/81 B, push 0x49) отклонены обоими декодерами; 89 опубликованных фреймов — 0 расхождений; реестр: 80 B ≤ 83, `allowed_locators=["0x00"]` | **Чисто** |
| Живой `0x13` (регтест-артефакт) | Независимый парсер `t_rebind_raw_hex`: txid совпал; `nVersion 0x7100`; один `OP_NAME_UPDATE id/t6-alice-v1` со значением `{}` и один `SLNK 0x13` (80 B, value 0, `delay_blocks=144`); тратится `consent_utxo` из `T_offer` | **Чисто** |
| Записанные nc28.0-транзакции | 25/25 `*_raw_hex`: txid пересчитан по non-witness сериализации, SLNK-фреймы и NAME-операции декодированы | **25/25** |
| SPEC-01 §7 (порядок кодов провода) | Матрица из 22 случаев по прозе Steps 1–5 (`01`+`null`, `01`+dup, `NaN`+dup, глубина 16/17, суррогаты, U+007F, BOM, неканонический порядок/escape) | **22/22** по прозе. Внутренний порядок Step 2 (глубина раньше `NaN`/незакрытых) зафиксирован отдельно |
| I-JSON `clientDataJSON` | 14 случаев: глубина 16/17, дубли (включая экранированные), `NaN`, `1e9999`, одиночный суррогат, нехарактеры в значении и ключе, BOM, корень-массив | **14/14** |
| Детерминированный CBOR | 27 случаев: глубина 16/17 (map, array, tag), дубли `0/0.0/-0.0`, `-1/-1.0`, `23/23.0`, порядок RFC 8949 (не RFC 7049), shortest-form, indefinite, f16/f32/f64, NaN, simple, UTF-8, хвост | **24/27**; 3 — bignum (L-3) |
| SSHSIG | Системный OpenSSH 10.2p1 `ssh-keygen -Y verify`: `d15-hw-auth-challenge-ssh-ed25519-admit`, `owner_command_ssh_ed25519` и опубликованная stock-keygen подпись — exit 0; порча бита и чужое сообщение — 255; 103-байтный преимейдж равен эталону | **Чисто** |
| `blocks[block_hash] == confirmed_height` в векторах | 10 975 подтверждённых tx в 1 680 ChainView всех 9 наборов. Нарушения только в 3 намеренных негативах и в 1 фрагменте RFC 7396 `chain_patch`, где `block_hash` наследуется | **Чисто** (с учётом L-4) |
| Witness Profile W — привязка `wit[-1]` к prevout | Исполнено: базовые P2WPKH и P2WSH дают ADMIT; sighash `0x02` и битый `0x30…` дают `CHAIN_TX_CONSTRUCTION` без записей. По коду ([`:2266-2292`][v-2266]) и живому прогону: HASH160 для P2WPKH (ровно 2 элемента), SHA256 для P2WSH, снятие NAME-префикса | Чисто; **кроме H-2** |
| B2: chain-bound журнал | см. §1 | **Чисто** (формула — H-1) |
| B3: транзитивный RBF | см. §1 | **Чисто** |
| Мутационный аудит | Перечисление мест: ref 272/152/261, verifier 738/645/313, adapter 12/56 = **2 449**, все ≥ `floor.json`. Повторён полный прогон всех 8 комбинаций target × mode (`--min-kill-pct 100`) | **2 449/2 449** убиты, совпадает с CHANGELOG. Строго семантически — 2 204/2 449 (90,0 %): 243 мутанта убиты исключением, 2 по таймауту (`gates/mutation-summary.tsv`) |
| Живые 8 трасс nc28.0, regtest (§7.1) | Харнесс репозитория без изменений, из чистого `git archive`, с перехватом RPC | **PASS** за 875 s; высота 916 равна записанной; 351/351 полей записи и 115/115 вердиктов совпали с `observed-traces.json` |
| Живой `0x13` и `0x0B` внутри `OP_NAME_UPDATE` (§7.1) | Сырые байты: txid тремя способами, декодер Core `namecoin-tx`, независимый разбор фрейма | **Чисто**: 80 B и 50 B, `nulldata`, `0x7100`; `b2_reg_txid` указывает на реальный FIRSTUPDATE; `reg_h ≤ h_c ≤ h_conf`, `SIGHASH_ALL`, без смены владельца |
| Relay-политика nc28.0 (§7.2) | `testmempoolaccept` при `-acceptnonstdtxn=0` | 42/50/80/83 B приняты, 84 B — `scriptpubkey`; default `-datacarriersize=83` |
| Консенсусный паритет с mainnet (§7.3) | AuxPoW, PoW, ретаргет, MTP, chainwork, истечение имён и SegWit-доказательства — против самого узла | **0 расхождений**: 3 548 заголовков, 423 ретаргета, 3 549 медиан, 3 234 приращения работы, 19 714 имён, 40 доказательств |
| Сквозной Tier-2 SPV на mainnet (§7.4) | 86 страниц, 34 447 настоящих заголовков, цепочка через `next_header_checkpoint`/`next_cursor` | **ADMIT** на всех страницах; 5 видов порчи отвергнуты |

### Границы проверенного

- **Исправление первой версии.** В ней было сказано, что `namecoind v28.0` локально нет и поэтому восемь трасс вживую не перезапускались. Это неверно. Namecoin Core v28.0 установлен вне `PATH`, и проверка `command -v` его не нашла; при этом он работает как пользовательский сервис — синхронизированный архивный узел mainnet (`txindex=1`, `namehistory=1`, `prune=0`). Живое воспроизведение выполнено в §7, включая `0x13`, `0x0B` внутри `OP_NAME_UPDATE` и SSHSIG через системный `ssh-keygen`. Офлайн-проверки регтест-доказательств из первой версии остаются в силе: 25 сырых транзакций, `t_rebind`, SPV-фикстура Trace-07, `SHA256SUMS`, `--self-check`.
- Удалённые хосты не использовались. Майннет-узел синхронизируется по P2P сам; зонды §7 обращались к нему только по локальному RPC, белым списком методов чтения. Цитаты исходников nc28.0 (`init.cpp`, `rawtransaction.cpp`) в `codes_notes` — статические ссылки на публичный тег; поведение L-1 теперь подтверждено и вживую.
- Живые наблюдения §7 по природе не детерминированы: вершина цепи растёт, txid регтеста зависят от времени блоков. Детерминированный снимок `observations.json` их не включает; они лежат отдельно в `live/` вместе с высотой и хэшем вершины.
- Зонды исполняют эталонный верификатор как **объект проверки**. Вердикты сравниваются с текстом спецификации и с независимыми пересчётами, а не с самим эталоном. Это не сертификация всех путей кода.
- Мутационный аудит, как и CI, считает «убитым» и мутанта, упавшего с исключением. Строгая семантическая доля (2 204/2 449) взята из разбивки отчёта инструмента; отдельный прогон `--strict-semantic` не выполнялся. Наличие 243 «убийств исключением» не дефект, но 100 % не означают, что каждое изменение логики ловится проверкой вердикта.
- Окружение: Python 3.14.4, jsonschema 4.26.0. CI использует Python 3.12 и `jsonschema>=4.23,<5`. Различий не обнаружено: все гейты зелёные.
- `profiles/drafts/` (не нормативны) проверены только в объёме L-пунктов.

---

## 4. Рекомендованный порядок до тега rc1

1. **H-1.** Исправить формулу `c(0)` в `SPEC-06:199`, `RUNNERS.md:70/210` и CHANGELOG под вектор (код не трогать).
2. **H-2.** Решить, какое поведение Witness W нормативно, и привести к нему прозу и код. Добавить позитивный и негативный вектор с лишним не-DER элементом P2WSH.
3. **H-3.** Убрать `new_removed.pop` — метки только монотонны. Добавить вектор «два реорга: ADMIT на D, затем возврат на C → `MANIFEST_ROLLBACK`».
4. **M-1…M-3.** Закрыть или явно задокументировать как errata. M-1 и M-2 — уточнение прозы и схемы Tier-2. M-3 — опубликовать таблицу кодов и выровнять `pin_mismatch_err`. Для M-1 учесть §7.4: от выбранного варианта зависит, нужен ли верификатору checkpoint у каждой регистрации.
5. Повторить `run_gates.sh` и `observations.py`. Для H-1…H-3 ожидаемые значения в `observations.json` должны измениться на «совпадает с прозой». Живую часть повторить через `live/run_live.sh`.
6. Харнесс трасс: сохранять сырые байты всех транзакций, включая `brk_raw` (L-11), как это делает `live/run_traces_capture.py`.

---

## 5. Воспроизведение

| Проверка | Результат |
|---|---|
| `python3 tools/speclint.py --require-jsonschema` | PASS, 29.1 s: «11 normative docs \| 123 unique rule IDs \| 39 object types \| 90 refusal codes (90/90 executed) \| 15 schemas \| 9 vector suites (309 crypto/logic checks, 1863 live verifier checks, 10/10 verifier mutations killed, 11955 Draft 2020-12 schema checks)» |
| `python3 tools/nc_rpc_adapter.py` | PASS (self_test) |
| `run_traces_regtest.py --self-check` | PASS (AST, реестр кодов, 80B `0x13`, D17-B15, Trace 01/08, SHA256SUMS, artifact_sha256) |
| `sha256sum -c SHA256SUMS` (traces-regtest, p2a-regtest) | 3/3 OK, 3/3 OK |
| `build_bundle.py --version v1.0.0-draft.17 --check` | 1 023 103 B, sha256 `c737899116e6dd868fd3301d50052c5b6318d046b4e6aa47d0bfac900141d314` |
| `build_site.py --version v1.0.0-draft.17` (`--archive-tags none`) | 105 файлов, тот же bundle sha256; в версии есть `vectors/RUNNERS.md` и `conformance/schemas/chainview.schema.json` (побайтно равны репозиторию); все 16 `$id` схем разрешаются внутри сайта |
| `gen_vectors.py`, `PYTHONHASHSEED=1` и `42` | 9/9 SAME (`gates/determinism.tsv`) |
| `mutation_audit.py --target {ref,verifier,adapter} --mode … --min-kill-pct 100` | 8/8 комбинаций rc=0; ref 685/685, verifier 1 696/1 696, adapter 68/68 (`gates/mutation-summary.tsv`) |
| `observations.py` (все зонды), `PYTHONHASHSEED=1` и `42` | Побайтно идентично; sha256 снимка указан в `gates/observations.sha256` |
| `live/run_traces_capture.py` (8 трасс, nc28.0 regtest) | PASS за 875,06 s (`live/live-traces-pass.txt`, `live/observed-traces.live.json`) |
| `live/decode_capture.py` | 242/242 txid совпали тремя способами; 47 SLNK-фреймов; 0 расхождений вердиктов (`live/live-regtest.json`) |
| `live/nc28_regtest_policy.py` | L-1 подтверждён; relay 42–83 B принят, 84 B отвергнут (`live/regtest-policy.json`) |
| `live/nc28_mainnet.py` (mainnet, только чтение) | 9/9 подпроверок без расхождений; вершина 853 975 (`live/live-mainnet.json`) |

```sh
A=audit-artifacts/draft17-standards-review
# 1) гейты на чистом git archive (лог и сводка — в <scratch>/gates)
bash $A/run_gates.sh "$PWD" 42cffe8ab9d2e207ffaab8b6b9e406068df43995 /abs/scratch "$(command -v python3)"
# 2) все зонды -> единый JSON (офлайн; нужен jsonschema>=4.18 с referencing; ssh-keygen опционален)
PYTHONDONTWRITEBYTECODE=1 python3 $A/observations.py --repo "$PWD" --out /abs/scratch/observations.json
cmp /abs/scratch/observations.json $A/observations.json   # побайтно в том же окружении; sshsig_openssh фиксирует версию OpenSSH
# 3) отдельный зонд или ключ
PYTHONDONTWRITEBYTECODE=1 python3 $A/probes/journal_wire.py --repo "$PWD" --only c0_definitions,witness_w
# 4) живое дополнение §7: нужен Namecoin Core v28.0 (namecoind, namecoin-cli, namecoin-tx);
#    к mainnet-узлу — только чтение по локальному RPC (cookie из его datadir)
bash $A/live/run_live.sh "$PWD" 42cffe8ab9d2e207ffaab8b6b9e406068df43995 /abs/scratch "$(command -v python3)" /path/to/namecoin-28.0/bin ~/.namecoin
```

## 6. Состав артефактов

- `REPORT.md` — этот отчёт.
- `observations.json` — снимок всех наблюдений. Ключи: `journal_wire`, `quotas_budget`, `reorg_b3_b4`, `spv`, `codes_notes`, `reviewed_trees`.
- `observations.py` — запуск всех зондов.
- `run_gates.sh` — гейты релиза на чистом архиве.
- `probes/_common.py` — независимые примитивы.
- `probes/journal_wire.py` — B2, `c(0)`, `0x13`, регтест-доказательства, W, ChainView-скан, SPEC-01 §7, I-JSON, CBOR, SSHSIG.
- `probes/quotas_budget.py` — B1, H2.
- `probes/reorg_b3_b4.py` — B3, B4.
- `probes/spv.py` — B5, H1, Tier-2.
- `probes/codes_notes.py` — M1, M2, L1, Implementation Notes.
- `fixtures/namecoin-mainnet-headers.json` — настоящие заголовки mainnet. Перепроверяются зондом при каждом запуске.
- `gates/` — сводки и логи гейтов: `summary.tsv`, `determinism.tsv`, `env.txt`, логи инструментов, `site-files.txt`, `bundle.sha256`, `mutation-summary.tsv`, `observations.sha256`.
- `live/` — живое дополнение §7 (не детерминировано).
  - Скрипты:
    - `run_live.sh` — порядок шагов;
    - `run_traces_capture.py` — запуск харнесса трасс без изменений, с перехватом RPC;
    - `decode_capture.py` — тройная сверка txid, декодер Core, разбор фреймов, сравнение вердиктов;
    - `nc28_regtest_policy.py` — prune/txindex и relay `OP_RETURN` на одноразовых узлах;
    - `nc28_mainnet.py` — паритет с mainnet и сквозной Tier-2.
  - Результаты: `live-traces-pass.txt`, `observed-traces.live.json`, `trace-07-tier2-spv-fixture.live.json`, `live-regtest.json`, `regtest-broadcasts.json` (сырые байты 242 принятых транзакций), `regtest-policy.json`, `live-mainnet.json`.

---

## 7. Дополнение: живая проверка на Namecoin Core v28.0

Выполнено 2026-12-01 по тому же коммиту `42cffe8`. Харнесс и эталон взяты из чистого `git archive`, файлы репозитория не менялись. Скрипты и результаты лежат в `live/`. Наблюдения по природе не детерминированы, поэтому в каждом результате записаны высота и хэш вершины.

### 7.0 Узел-оракул

| Параметр | Значение |
|---|---|
| Версия | Namecoin Core `v28.0.0` (`/Satoshi:28.0.0/`, protocol 110016) |
| Цепь | `main`; `blocks = headers` (853 975 при финальном прогоне); `initialblockdownload = false`. При первой проверке было 10 исходящих пиров: 7 на той же высоте, остальные отставали на 1–22 блока |
| Индексы | `txindex` синхронизирован до вершины, `namehistory=1`, `prune=0` |
| Доступ | локальный RPC с cookie-аутентификацией, белый список из 12 методов чтения; кошельки и отправка транзакций не используются |

### 7.1 Восемь трасс вживую и разбор сырых байтов

- **Запуск.** `run_traces_capture.py` вызывает `conformance/traces-regtest/run_traces_regtest.py` через его собственный `main()`. Единственное вмешательство — сквозная обёртка над `subprocess.run`, которая копирует RPC-трафик `namecoin-cli`.
- **Результат:** `PASS: All 8 … traces verified live … in 875.06s`. Конечная высота 916 совпадает с записанной. Все порождённые процессы остановлены, временные каталоги удалены.
- **Сверка с публикацией.** Все 351 поле живой записи совпадают с `observed-traces.json` после нормализации хэшей, txid и времени. 115 полей вердиктов и кодов совпадают байт в байт.
- **Транзакции.** Узел принял 242. Ещё 2 отказа ожидаемы харнессом: `non-BIP68-final` до CSV и HTTP 403 на `sendrawtransaction` от read-only наблюдателя.
- **Тройная сверка txid** (ответ узла, офлайн-декодер Core `namecoin-tx -json`, собственный разбор): 242/242. Версии: `0x7100` ×118 (все name-транзакции), `0x2` ×122, `0x3` ×2 (TRUC/P2A).
- **Name-операции.** Собственный разборщик и декодер Core согласны на всех 118: 29 `NAME_NEW`, 29 `NAME_FIRSTUPDATE`, 60 `NAME_UPDATE`.
- **SLNK.** 47 фреймов 13 действий. Все с нулевой суммой, тип Core `nulldata`, длина push равна длине payload. Длины скриптов — 42 B, 80 B (`0x13`) и 50 B (`0x0b`), как в [`SPEC-02 §5.2`][s02-220].

| Проверка | `0x13 VOLUNTARY_REBIND` | `0x0B` внутри `OP_NAME_UPDATE` |
|---|---|---|
| txid | `0ca30d2d…4ce53722` (h 474) | `26a887d7…866619c0` (h 890) |
| Скрипт | 80 B: `6a 05 SLNK 13 48 <72 B>`; Core: `nulldata` | 50 B: `6a 05 SLNK 0b 2a <42 B>`; Core: `nulldata` |
| Транзакция | `nVersion 0x7100`; та же транзакция обновляет `id/t6-alice-v1` значением `{}` | `nVersion 0x7100`; `OP_NAME_UPDATE id/t8-univ` |
| Поля фрейма | version 1, `loc_type 0`, `delay_blocks 144`. `b2_reg_txid` в display order — реально отправленный `NAME_FIRSTUPDATE id/t6-alice-v2` на закодированном vout | version 1, `loc_type 0`, `h_c = 888`. Регистрация на h 825, то есть `825 ≤ 888 ≤ 890` ([`SPEC-02:248`][s02-248]) |
| Авторство | — | вход имени подписан `SIGHASH_ALL` (`0x01`), скрипт владельца не меняется (non-transfer) |
| Вердикт холодного наблюдателя | Trace 06 — как записано | до фрейма — ADMIT; после — `CRED_ISSUER_CLOSED` |

**SSHSIG.** Trace 08 подписывает системным `ssh-keygen -Y sign` (`ssh_keygen_binary_used: true`). Проверка подписей стоковым OpenSSH 10.2 — в §3.

### 7.2 Политика nc28.0 на одноразовых regtest-узлах

| Конфигурация или проверка | Результат nc28.0 | Значение для спецификации |
|---|---|---|
| `-prune=1 -txindex=1` | не стартует: «Error: Prune mode is incompatible with -txindex.», код 1 | Implementation Note [`SPEC-02:31`][s02-31] рекомендует неработоспособную пару (L-1) |
| `-prune=550 -txindex=1` | то же | совпадает с текстом Note |
| `-prune=1 -namehistory=1` | стартует | — |
| `-prune=1` без `txindex` | `pruned: true`, `automatic_pruning: false`; `getindexinfo` → `{}`; `getrawtransaction` без хэша блока — ошибка −5 | адаптер: `txindex=false`; верификатор: `CHAIN_UNHEALTHY` ([`SPEC-02:63`][s02-63]) |
| `OP_RETURN` 42 / 50 / 80 / 83 B при `-acceptnonstdtxn=0` | приняты `testmempoolaccept` | запас 80-байтного `0x13` до лимита — 3 байта |
| `OP_RETURN` 84 B | `scriptpubkey` (нестандартная транзакция) | лимит 83 B подтверждён; default `-datacarriersize=83` по `namecoind -help` |

### 7.3 Консенсусный паритет эталона с mainnet

Оракул — сам узел: каждый отдаваемый им блок прошёл консенсус nc28.0. Эталон сравнивается с узлом и с независимыми реализациями из `live/nc28_mainnet.py`.

| Проверка | Объём | Расхождения |
|---|---|---|
| Генезис `getblockhash 0` против пина `SPEC-02:48`; 15 заголовков `fixtures/namecoin-mainnet-headers.json` (hex, hash, time, bits, mediantime, chainwork) | 15 | 0 |
| `sl.verify_namecoin_auxpow` / `verify_namecoin_header_pow`: полная эпоха 850 740–853 975, границы эпох (19 200, BIP66 250 000, SegWit 475 000), 300 случайных высот | 3 548 (3 534 AuxPoW) | 0; независимый `CAuxPow::check` — 0; разбор AuxPoW совпал с `getblock` Core на 30/30 |
| Негативные контроли AuxPoW: бит nonce родителя, `chain_merkle_nonce+1`, ветка coinbase, высота 19 199, `nTime+1` | 25 | все отвергнуты |
| `mediantime` Core против окна MTP, включая короткие окна у генезиса; правило `time(h) > MTP(h−1)` | 3 549 + 3 223 | 0 |
| `compute_namecoin_next_bits` + `namecoin_retarget_ancestor_height` на **каждой** границе 2 016…852 768 | 423 | 0; контроль «биткоин-стиль» `H−2016` — 412 расхождений |
| Формула работы верификатора ([`:9353`][v-9353]) против приращений `chainwork` | 3 234 | 0, сумма совпала |
| Предикат истечения `eval_h ≥ h_upd + 36000` против `expired`/`expires_in` из `name_scan` (±1500 подтверждений от `D`) | 19 714 имён | 0 |
| `sl.verify_segwit_name_update_proof` на последних настоящих P2WPKH `OP_NAME_UPDATE` | 40 | 0; порча ветки txid и чужой валидный ключ отвергнуты 40/40 |

Наблюдения для практики:
- AuxPoW-заголовок в JSON занимает в среднем 2 380 B, максимум 12 784 B. Это около 440 заголовков на страницу в 1 MiB — совпадает с оценкой [`PROFILE-artifact-v1:57`][pa-57].
- Только 9 из 40 обновлений сохраняют адрес владельца (`owner_authored`). Остальные переводят имя на новый адрес, как стандартный `name_update` без `destAddress`. Это подтверждает, что предупреждение [`SPEC-03:38`][s03-38] нужно; замечанием это не является.

### 7.4 Сквозной Tier-2 SPV на настоящих именах mainnet

`nc28_mainnet.py` строит страницы `seallink-tier2-name-history/1` из данных узла:
- заголовки с AuxPoW разбираются из сырых байтов;
- `SegWitNameUpdateProof` собираются с собственными ветками Меркла (txid/wtxid);
- каждая страница — не больше 1 MiB JCS;
- страницы цепляются только через `next_header_checkpoint` и `next_cursor`, которые вернул сам верификатор.

| Имя | История | Страницы и заголовки | Результат |
|---|---|---|---|
| `u/jonaldomo` | FIRSTUPDATE 819 373 → UPDATE 853 819 (продление через 34 446 блоков, меньше `D`) | 86 страниц, 34 447 заголовков, 84,8 MB JCS, максимум 996 325 B | ADMIT на всех; пройдено 17 ретаргетов; перенесённый `epoch_start_time = nTime(B−2017)` |
| `d/jk1` | FIRSTUPDATE 827 727 → UPDATE 828 001 → UPDATE 828 006; значения — канонический JSON `{"nostr":…}` | 1 страница, 280 заголовков | ADMIT, 3 проверенных обновления |

Контроли:
- **Отвергаются как `TICKET_PROOF_INVALID`** (первые три — на странице с первой границей ретаргета):
  - «наивный» `epoch_start_time = nTime(B−2016)`;
  - порча родителя AuxPoW;
  - пропуск заголовка;
  - `recent_11_times` из 10 элементов;
  - чужая валидная `expected_owner_policy`.
- `final_owner_policy = null` у обоих имён: последнее обновление перевело имя на ключ, ещё не раскрытый в цепи. Это ожидаемо — такой ключ знает только сам владелец-презентер.

**M-1 на реальных данных.** Checkpoint поставлен за 1000 блоков до FIRSTUPDATE.
- Эталон принимает по 3 header-only страницы без курсора (форма вектора `d14-b08-tier2-bridging-next-header-checkpoint-admit`), хотя проза требует `TICKET_PROOF_INVALID`.
- Каждый такой ADMIT возвращает `final_owner_policy`, равную непроверенной `expected_owner_policy`, при нуле проверенных обновлений.
- Перенесённый checkpoint совпадает с независимо посчитанным на высоте FIRSTUPDATE, и затем страница регистрации получает ADMIT.
- По прозе (page 1 обязана содержать FIRSTUPDATE) checkpoint должен лежать не дальше ~280–410 блоков до регистрации: столько заголовков вмещает одна страница вместе с доказательствами обновлений.

### 7.5 Что это меняет

- **Вердикт** тот же: NO-GO на `42cffe8`, блокеров 0, High H-1…H-3.
- **Новых замечаний нет.** Живые проверки не нашли ни одного расхождения эталона с nc28.0 или с публикацией.
- **L-1** подтверждён вживую.
- **L-11:** пробел доказательств закрыт для этого аудита — сырые байты сохранены в `live/regtest-broadcasts.json`. Рекомендация харнессу остаётся.
- **M-1** остаётся Medium: модуль опциональный, внутрипротокольного потребителя нет. Но §7.4 показывает, что выбор ремонта определяет, нужен ли верификатору checkpoint у каждой регистрации.
- **Подтверждено вживую:**
  - B5/H1 — MTP Core-точный на реальных заголовках;
  - chain-bound `FencedJournal` при рестарте (Trace 03, 04);
  - транзитивный `checkpoint_state_id` и честный RBF-реорг без ложного `LOG_COMPROMISED` (Trace 07, 08).

### 7.6 Границы живой части

- **Вершина и истечение.** Майннет-зонды только читают; вершина при наблюдении — 853 975 (`3d03f32b…`). Точные смещения истечения −3…+3 на этой вершине в цепи не встретились (ближайшие −117 и +61), поэтому граница сверена по формуле `expires_in` на 19 714 именах.
- **Выбор имён для Tier-2.** Нужны имена с раскрытыми ключами и значениями, допустимыми `name-value.schema.json`. Типичные имена `d/` со строковыми значениями отвергаются by design.
- **Регтест-txid.** В живом прогоне они отличаются от записанных из-за другого времени блоков. Поэтому сравнение идёт по нормализованной структуре и точным вердиктам.
- **Ошибка в моём зонде.** Первая версия зонда политики читала консоль узла через PIPE, который никто не опустошал, и дважды подвесила одноразовый regtest-узел. Оба узла остановлены, их каталоги удалены, исправленный зонд прошёл. Майннет-узел не останавливался и не перенастраивался.

[s00-110]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-00-architecture.md#L110
[s01-81]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-01-wire-and-crypto.md#L81
[s02-31]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-02-ledger-and-names.md#L31
[s02-38]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-02-ledger-and-names.md#L38
[s02-63]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-02-ledger-and-names.md#L63
[s02-167]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-02-ledger-and-names.md#L167
[s02-192]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-02-ledger-and-names.md#L192
[s02-220]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-02-ledger-and-names.md#L220-L224
[s03-87]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-03-identity-and-custody.md#L87
[s03-149]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-03-identity-and-custody.md#L149-L150
[s03-150]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-03-identity-and-custody.md#L150
[s05-152]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-05-contracts-and-credentials.md#L152
[s05-160]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-05-contracts-and-credentials.md#L160
[s05-162]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-05-contracts-and-credentials.md#L162
[s06-24]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-06-grants-and-delegation.md#L24
[s06-77]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-06-grants-and-delegation.md#L77-L79
[s06-145]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-06-grants-and-delegation.md#L145
[s06-199]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-06-grants-and-delegation.md#L199
[pa-52]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/profiles/PROFILE-artifact-v1.md#L52
[pa-53]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/profiles/PROFILE-artifact-v1.md#L53
[pa-55]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/profiles/PROFILE-artifact-v1.md#L55
[pa-57]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/profiles/PROFILE-artifact-v1.md#L57
[pa-59]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/profiles/PROFILE-artifact-v1.md#L59
[pa-62]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/profiles/PROFILE-artifact-v1.md#L62
[pm-107]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/profiles/PROFILE-mail-v1.md#L107
[sch-177]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/schemas/profile-artifact.schema.json#L177-L189
[rcs-409]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/schemas/runner-contract.schema.json#L409
[rcs-1560]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/schemas/runner-contract.schema.json#L1560
[rcs-2414]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/schemas/runner-contract.schema.json#L2414
[rc-46]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/registry/refusal-codes.json#L46
[run-8]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/vectors/RUNNERS.md#L8
[run-70]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/vectors/RUNNERS.md#L70
[run-210]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/vectors/RUNNERS.md#L210
[w-1127]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/vectors/wire-jcs-and-hashes.json#L1127
[cl-16]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/CHANGELOG.md#L16
[r-149]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_ref.py#L149-L152
[r-162]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_ref.py#L162-L171
[r-1272]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_ref.py#L1272-L1414
[v-491]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L491-L529
[v-834]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L834-L842
[v-1037]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L1037-L1040
[v-1327]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L1327-L1331
[v-1484]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L1484-L1497
[v-1713]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L1713-L1719
[v-2294]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L2294-L2309
[v-3410]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L3410-L3411
[v-3502]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L3502-L3504
[v-3505]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L3505-L3514
[v-3528]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L3528-L3536
[v-3703]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L3703-L3704
[v-7711]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L7711-L7712
[v-9277]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L9277-L9279
[v-9359]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L9359
[v-9363]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L9363-L9369
[v-9386]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L9386-L9393
[v-9566]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L9566-L9573
[v-10368]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L10368-L10369
[v-10718]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L10718-L10760
[v-11443]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L11443
[v-11810]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L11810-L11825
[a-664]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/nc_rpc_adapter.py#L664-L673
[t-4474]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/conformance/traces-regtest/run_traces_regtest.py#L4474
[v-2266]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L2266-L2292
[v-9353]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/tools/seallink_verifier.py#L9353
[s02-248]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-02-ledger-and-names.md#L248
[s03-38]: https://github.com/relux-works/seallink-spec/blob/42cffe8ab9d2e207ffaab8b6b9e406068df43995/spec/SPEC-03-identity-and-custody.md#L38
