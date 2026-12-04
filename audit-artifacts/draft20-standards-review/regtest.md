# Namecoin Core 28 и трассы 01–09

## Независимый двухнодовый прогон

Официальный runner из чистого `git archive e28f381` завершился с кодом **0** на двух локальных Namecoin Core **v28.0.0** за **1571,69 с**. Высота B — **1320**. Все 108 именованных результатов девяти трасс и четыре отдельных офлайн-результата совпали с опубликованными после декодирования JSON. Совпали все 19 счётчиков действий (75 выходов). Из свежего отчёта независимо повторно разобраны 19 raw-транзакций, хэш txid, индекс vout и код действия у каждой совпали. Оба узла штатно остановлены. Данные свежей цепи, включая txid, отличаются от архивных. [Полный результат](regtest-live.json) · [Новый SPV fixture](regtest-live-spv.json) · [Вывод runner](regtest-live.log) · [Хэши, числа и перепроверка](regtest-evidence.log).

## Опубликованные свидетельства

В теге обе ведомости `SHA256SUMS` совпали с файлами, 2/2 в `conformance/traces-regtest/` и 3/3 в `conformance/p2a-regtest/`. Отдельно пересчитаны 21/21 значения `artifact_sha256` в `observed-traces.json`. Они связывают опубликованный прогон с исходным кодом, реестром действий и схемами. `git diff --exit-code v1.0.0-draft.19 v1.0.0-draft.20 -- conformance/p2a-regtest` завершился с кодом 0. [Исходная таблица хэшей](../../conformance/traces-regtest/observed-traces.json#L2) · [Журнал проверки](regtest-evidence.log).

Официальный `run_traces_regtest.py --self-check` прошёл без пропусков. Дополнительно [check_regtest_evidence.py](check_regtest_evidence.py) независимо разобрал сериализацию 19 сохранённых транзакций, отбросил SegWit-данные при вычислении txid и сверил действие по указанному vout с незарезервированными кодами реестра. Длины scriptPubKey составили 78 и 82 байта для 0x0c и 0x13. В raw-транзакции родителя P2A есть выход `51024e73` на 240 sat. Метка `dust` для 239 sat зафиксирована отдельно. Наблюдатель сканирует подтверждённые блоки и mempool B, считает все совпавшие выходы и сохраняет в provenance первую транзакцию по каждому коду. Опубликованные 75 — сумма счётчиков, а для самостоятельной побайтовой сверки из JSON доступны 19 образцов. [Сканирование](../../conformance/traces-regtest/run_traces_regtest.py#L6424) · [Сохранение первого образца](../../conformance/traces-regtest/run_traces_regtest.py#L6456).

Отдельный двухнодовый положительный контроль P2A также исполнен заново на nc28.0 с совпадающим test framework и coincurve 21.0.0. Пакет с выходом P2A 100 000 sat появился в mempool узла B до майнинга, обе транзакции подтвердились. Полученный JSON побайтово совпал с опубликованным, SHA-256 `0a69b978ec299bdb56b4f4b3f48dbb2777025e6b1eb84065adb94b57a3c160b7`. Нижнюю границу 240 sat проверяет отдельный Trace 03. [Свежий результат](regtest-p2a.json) · [Утверждения P2A](../../conformance/p2a-regtest/p2a_peer.py#L94).

## Проверки в живом сценарии

| Требование | Наблюдение и критерий |
|---|---|
| Два независимых процесса | Разные временные datadir, единственная связь через loopback, стандартная политика, `txindex` и `namehistory`. Для B работают отключение кошелька и отдельный read-only пользователь из девяти RPC. Тест в начале проверяет отказ привилегированной операции. Оба процесса принадлежат harness. [Создание узлов](../../conformance/traces-regtest/run_traces_regtest.py#L401) · [Параметры и RPC](../../conformance/traces-regtest/run_traces_regtest.py#L514). |
| 01–02, 04–05 | Почтовый допуск и отзыв, смена опекуна, CSV и закреплённые осознанные ассенты, принятие подопечного, исторические дипломы, истечение и повторная регистрация. [01](../../conformance/traces-regtest/run_traces_regtest.py#L932) · [02](../../conformance/traces-regtest/run_traces_regtest.py#L1276) · [04](../../conformance/traces-regtest/run_traces_regtest.py#L2700) · [05](../../conformance/traces-regtest/run_traces_regtest.py#L3111). |
| 03, CastToBool и P2A | Политика mempool отклоняет оба неминимальных селектора. После помещения транзакций в блок `00` даёт `ADMIT`, `02` — `SEAL_SPENT`. 240 sat проходят в пакете, 239 sat получают `dust`. [Исполнение](../../conformance/traces-regtest/run_traces_regtest.py#L2342) · [Вердикты](../../conformance/traces-regtest/run_traces_regtest.py#L2608) · [Поля P2A](../../conformance/traces-regtest/run_traces_regtest.py#L2671). |
| 06, `unsupported_script` и минимальный бэкап | Для наблюдаемой чужой P2PKH-регистрации проверяются `history_truncated == false` и тип `unsupported_script`. Из `origin/1` и активного B₃ восстанавливаются активное имя и seq=3 без JSON B₁ и B₂. [Утверждения сценария](../../conformance/traces-regtest/run_traces_regtest.py#L3640) · [Выход](../../conformance/traces-regtest/run_traces_regtest.py#L3739). |
| 07, TEA, переход 2→4 и холодная ротация | Gatekeeper закрепляет notary/issuer через имя и регистрацию. В цепи меняются ключ роли и владелец P2WPKH→P2WSH 2-of-2. Внешний TEA для seq=2 допускает cp4, неверный seq получает `CHAIN_FRAME_INVALID`. Отозванный билет получает `ARTIFACT_POLICY_DENIED` без записи в журнал. Отдельная проверка cp4 с доказательством включения продвигает сохранённый seq=2 до 4. [Пины](../../conformance/traces-regtest/run_traces_regtest.py#L3948) · [Ротация](../../conformance/traces-regtest/run_traces_regtest.py#L4049) · [Билет](../../conformance/traces-regtest/run_traces_regtest.py#L4089) · [TEA](../../conformance/traces-regtest/run_traces_regtest.py#L4109) · [Смена головы](../../conformance/traces-regtest/run_traces_regtest.py#L4123). |
| 08–09, отзыв акта и handover | Проверяются 0x0b для cred/log_seal, переживание изменения эпохи, допуск handover через терминальный TEA и исходный root_log_id. Для on-chain 0x05 с верным документом наблюдается `CRED_REVOKED_FOR_CAUSE`, с несоответствующим — `CHAIN_FRAME_INVALID`. [08](../../conformance/traces-regtest/run_traces_regtest.py#L4446) · [Документ](../../conformance/traces-regtest/run_traces_regtest.py#L5698) · [Handover](../../conformance/traces-regtest/run_traces_regtest.py#L6106). |

## Low — единица подсчёта результатов

`conformance/traces-regtest/README.md:3` называет 108 результатов «Tier1Verifier verdicts». Фактически `verdicts` содержит по трассам **5, 10, 13, 3, 10, 9, 15, 21, 22** именованных результата. Из них 102 имеют поле `verdict`, два имеют значение `true`, ещё четыре агрегируют несколько наблюдений или вызовов. Четыре отдельных офлайн-проверки в Trace 08 в 108 не включены. Для воспроизведения достаточно запустить скрипт ниже. Число 108 годится для сравнения набора именованных результатов, отдельный счётчик вызовов определил бы точное число вердиктов. [Обозначение](../../conformance/traces-regtest/README.md#L3) · [Closure](../../conformance/traces-regtest/run_traces_regtest.py#L2047) · [Mempool](../../conformance/traces-regtest/run_traces_regtest.py#L3739) · [Составной результат](../../conformance/traces-regtest/run_traces_regtest.py#L4405) · [Офлайн-проверки](../../conformance/traces-regtest/run_traces_regtest.py#L5273).

## Воспроизведение

Из корня тега, с `jsonschema` в выбранном Python и путём к бинарникам nc28.0 в `NAMECOIN_BIN_DIR`, команды ниже пишут новые доказательства в отдельный временный каталог.

```sh
( cd conformance/traces-regtest && sha256sum -c SHA256SUMS )
( cd conformance/p2a-regtest && sha256sum -c SHA256SUMS )
git diff --exit-code v1.0.0-draft.19 v1.0.0-draft.20 -- conformance/p2a-regtest
python3 -I -B conformance/traces-regtest/run_traces_regtest.py --self-check
python3 -I -B audit-artifacts/draft20-standards-review/check_regtest_evidence.py \
    conformance/traces-regtest/observed-traces.json
run_dir=$(mktemp -d)
# Для отдельного P2A также нужны coincurve 21.0.0 и test/functional из nc28.0.
python3 -I -B conformance/p2a-regtest/p2a_peer.py \
    --bin-dir "$NAMECOIN_BIN_DIR" --framework-dir "$NAMECOIN_FUNCTIONAL_DIR" \
    --output-dir "$run_dir/p2a"
cmp conformance/p2a-regtest/observed-result.json "$run_dir/p2a/p2a-peers-01.json"
python3 -I -B conformance/traces-regtest/run_traces_regtest.py \
    --bin-dir "$NAMECOIN_BIN_DIR" --output-json "$run_dir/regtest-live.json" \
    --spv-fixture-out "$run_dir/regtest-live-spv.json"
python3 -I -B audit-artifacts/draft20-standards-review/check_regtest_evidence.py \
    "$run_dir/regtest-live.json" --compare conformance/traces-regtest/observed-traces.json
```
