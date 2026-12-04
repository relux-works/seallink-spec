# Приёмка журнала 0x14 и отзыва log_seal

Ревизия `e28f381ac290cb6ac3a0d2368449585fa0393f85`. Ссылки вида `путь:строка` указывают на эту ревизию. Основные результаты — одно противоречие, меняющее вердикт Mode 3, и два расхождения в проверке происхождения от якоря и сохранении состояния журнала. Проверка положительных векторов ниже использует публичный метод верификатора и один общий FencedJournal.

## Blocker — разные пороги объявления LOG_COMPROMISED после handover

`spec/SPEC-05-contracts-and-credentials.md:211` определяет границу числа переходов в Mode 3 как `(tail_a − seq_a) + seq_b`. Тот же параграф прямо сводит её к `seq_b` для терминального `cp_a`. При этом `spec/SPEC-05-contracts-and-credentials.md:185` требует, чтобы первый checkpoint преемника сохранил `denials_root` предшественника. Этот checkpoint допускает ноль изменений записи.

`tools/seallink_verifier.py:10808` реализует `(tail_a − seq_a) + (seq_b − 1) + Σ(tail_intermediate − 1)` для разных эпох. `tools/seallink_verifier.py:11082` и `:11153` применяют число к ограничениям состояния. Для пары «терминал L1 → checkpoint 3 непосредственно следующей эпохи L2» максимально допустимое приращение по явно записанной формуле равно 3, по коду равно 2. В случае ровно двух передач норма дополнительно упускает длину промежуточной эпохи. Для примера с терминалом L1, длиной L2 равной 5 и номером L3 равным 3 формула в тексте даёт 3, код даёт 6. Знак расхождения меняется. От результата зависит долговременное закрытие журнала (`tools/seallink_verifier.py:11278`). Поиск точных выражений воспроизводит наблюдение:

```sh
rg -nF 'delta = (cp_a_tail_seq - cp_a.seq) + cp_b.seq' spec/SPEC-05-contracts-and-credentials.md
rg -nF -e 'total = max(0, end_seq - 1)' -e 'return total + max(0, ent_seq - seq_a)' -e 'total += max(0, ent_seq - 1)' tools/seallink_verifier.py
```

Для устранения расхождения достаточно определить число **допустимых переходов** для произвольного числа промежуточных эпох и согласовать его с обязательным переносом корня. Для переносимой проверки нужны отдельные случаи на пределе и на единицу выше для соседних эпох и для цепочки с промежуточной эпохой. Python meta-test для перехода с нулевой пропускной способностью уже зафиксирован в `tools/seallink_verifier.py:22085`.

## High — после штатного перехода seq=2 → 4 журнал утрачивает проверяемые вершины дерева

`spec/SPEC-05-contracts-and-credentials.md:188` и `:195` требуют сохранять аутентифицированные вершины RFC 9162. На штатных положительных checkpoint 2 и checkpoint 4 число вершин в FencedJournal изменилось с 1 до 0. Обе вершины конечного дерева выводятся из присланного доказательства для листа 1 дерева размера 3. Для этого нужны сам подтверждённый лист, левый сосед и правый сосед из proof. Полученная пара сворачивается в подписанный `checkpoints_root`.

`tools/seallink_verifier.py:10176` проверяет inclusion proof. Массив `computed_next_peaks` заполняется лишь для последовательного прибавления одного checkpoint в `tools/seallink_verifier.py:10268` и `:10283`. При скачке и размере дерева, отличном от степени двойки, `:10399` сохраняет пустой массив. На следующем последовательном приращении проверка корня зависит от полноты этого массива (`:10277`). В опубликованном Trace 07 штатная проверка скачка приватного журнала 2 → 4 в `conformance/traces-regtest/run_traces_regtest.py:4134` утверждает `ADMIT` и `max_seq == 4`. Вершины этим утверждением не проверяются.

Команда из корня checkout. Требуется Python с зависимостями из `tools/requirements-ci.txt` либо эквивалентной установкой jsonschema. Входные checkpoint и наблюдения цепи взяты без изменений из двух положительных векторов (`vectors/security-conformance.json:677920` и `:678577`).

```sh
python3 -IB - <<'PY'
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path("tools").resolve()))
import seallink_ref as sl
from seallink_verifier import ChainView, FencedJournal, Tier1Verifier

ids = ("d11-0x14-checkpoint-seq2-chained-admit", "d11-0x14-checkpoint-seq4-terminal-admit")
with open("vectors/security-conformance.json") as stream:
    rows = {c["id"]: c["inputs"] for c in json.load(stream)["cases"] if c["id"] in ids}
first, last = (rows[key] for key in ids)
p, q = first["checkpoint"]["payload"], last["checkpoint"]["payload"]
leaves = [sl.ckpt_leaf(1, p["prev_checkpoint_id"]),
          sl.ckpt_leaf(2, sl.checkpoint_state_id(p)), sl.ckpt_leaf(3, q["prev_checkpoint_id"])]
proof = sl.rfc9162_inclusion_proof(leaves, 1)
left_neighbor, right_neighbor = proof["hashes"]
peaks = [sl.ckpt_node(bytes.fromhex(left_neighbor), leaves[1]).hex(), right_neighbor]
assert peaks == sl.rfc9162_peaks(leaves)
assert sl.rfc9162_root_from_peaks(peaks, 3) == q["checkpoints_root"]
v = Tier1Verifier()
j = FencedJournal("ab" * 32, chain_scope=("main", p["genesis"]))
for row, kwargs in ((first, {}), (last, {"head_inclusion_proof": proof})):
    result = v.verify_log_checkpoint(row["checkpoint"], row["checkpoint_txid"],
                                     ChainView(row["chain"]), journal=j, **kwargs)
    head = j.log_heads[p["log_id"]]
    print(result.verdict, head["max_seq"], len(head["checkpoints_peaks"]))
print("authenticated", len(peaks))
PY
```

Наблюдаемый вывод:

```text
ADMIT 2 1
ADMIT 4 0
authenticated 2
```

При доработке следует определить нормативное представление неполного набора вершин, условия восстановления вершин из доказательства и проверку состояния журнала в переносимом результате. Общая inclusion proof для одного листа не всегда позволяет восстановить отдельные хеши всех остальных вершин. Пример выше покрывает случай, в котором восстановить их можно.

## High — cold walk одного log_id может закончиться до доказательства происхождения от pin

Нормативное постусловие D20-DEC-2 в `spec/SPEC-05-contracts-and-credentials.md:157` требует, чтобы представленный checkpoint происходил именно от закреплённого checkpoint. Для холодного прохода без journal это существенно после реорганизации, если активная история того же log_id перестала содержать старый checkpoint якоря.

Статическая проверка состоит в сравнении двух успешных выходов функции обхода в `tools/seallink_verifier.py:9804` и `:9817`. Первый сверяет номер, terminal и условия script policy при совпадении txid с pin. Второй принимает полную историю от genesis, и его условие не учитывает наличие локального `anc_stop_txid`. Внешние проверки в `tools/seallink_verifier.py:9967`, `:10044` и `:10086` связывают лог, регистрацию и порядок seq. Результатом проверки в `:10132` выступает один флаг, который не различает эти две точки остановки. Идентификатор лога фиксирует genesis seal и выдающую сторону, но не конкретный checkpoint (`spec/SPEC-05-contracts-and-credentials.md:153`).

Проверить вывод можно чтением указанных выходов и их вызова. Динамический сценарий для этого замечания не запускался. Имеющийся переносимый отрицательный случай в `vectors/security-conformance.json:1842844` посвящён постороннему **log_id**. Для закрытия замечания достаточно требовать, чтобы холодный проход при pin подтверждал достижение именно этого checkpoint; отдельно определить, когда запись тёплого журнала уже несёт такое доказательство.

## Low — идентификаторы решений в артефактах

`CHANGELOG.md:12` и `:15` закрепляют D20-DEC-3 за пределом 4096 и D20-DEC-6 за ассентами. `tools/build_draft20_suite.py:658` маркирует контрактный пример как D20-DEC-3; `tools/build_draft20_suite.py:835` и `vectors/security-conformance.json:1850773` относят предел 4096 к D20-DEC-9. `decisions/ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md:5` приписывает расширение до 16 KiB D20-DEC-7, хотя `CHANGELOG.md:18` относит его к D20-DEC-9. Эти метки затрудняют подсчёт покрытия по решению.

## Область сверки

| Проверка | Результат и привязка |
|---|---|
| D20-DEC-1, Mode 4 raw | Схема требует одновременно два поля предшественника (`schemas/log.schema.json:586`), даже в режиме без JSON Schema есть проверка `tools/seallink_verifier.py:10527`. Для терминала вычисляется ID L2 по outpoint, владельцу и terminal root (`:10554`), затем проверяются фактический расход и SPK (`:11178`). Поведение для голого genesis, обычной головы, попытки закрыть L1 и закрытия L2 представлено в `vectors/security-conformance.json:1838418`, `:1838956`, `:1839569`, `:1840199`. Норма в `spec/SPEC-05-contracts-and-credentials.md:214`–`:218`. |
| D20-DEC-2, граница доверия | Закрытый LogCtx начинается в `schemas/runner-contract.schema.json:615` и не содержит якоря. Policy-схема в `schemas/log.schema.json:343`–`:388` ограничивает поля, сочетания продолжения/передачи, seq/terminal и обязательные поля. Соответствие root и пар предшественника проверяется в семантике (`tools/seallink_verifier.py:8865`), проверка точного pin — `:10075`, проверка идентификаторов линии — `:9328` и `:10044`. Положительное продолжение с обоих видов якоря и отрицательный off-pin зафиксированы в `vectors/security-conformance.json:1840842`, `:1841559`, `:1842209`, `:1842844`, точный permanent EOL — `:1843428`. Остаточное расхождение для того же log_id описано в замечании про cold walk. |
| D20-DEC-3, предел 4096 и Mode 3 без изменения записи | `spec/SPEC-05-contracts-and-credentials.md:154`, `:167`, `:211`; `schemas/log.schema.json:190` сохраняет PositiveUint53; `tools/seallink_verifier.py:9902` проверяет предел перед cold/stateful ветвлением; `:11253` проверяет Mode 4b. Полностью совпавший content address пропускает ветвь перехода и заканчивается отказом в `:11134`, `:11161`. Векторы на обе стороны предела и сохранение записи в `vectors/security-conformance.json:1366849`, `:1693180`, `:1850773`, `:799544`. |
| Catch-up во всех четырёх носителях | NotarizationTicketEntry, AbsentNotaryProof, ArtifactTicket имеют head/reorg-поля (`schemas/profile-artifact.schema.json:251`, `:282`, `:320`), PredecessorTerminalCheckpoint имеет их в `schemas/log.schema.json:390`; `LogCtx` передаёт общие поля (`schemas/runner-contract.schema.json:671`). Маршруты вызовов в `tools/seallink_verifier.py:11958`, `:12122`, `:11865`, `:9360` соответственно. Проверка минимального cumulative count при скачке и точного равенства на соседнем seq после реорга — `:10252`, `:10268`; значения на отрицательных случаях зафиксированы в `tools/build_draft20_suite.py:2804`, `:2865`. Результат для peaks приведён выше. |
| Терминальный RBF | При одинаковом semantic state ID выбор головы сохраняет peaks на том же seq (`tools/seallink_verifier.py:10386`), пересобирает handover outpoint из актуального txid (`:10424`), переносит его в журнал для осиротевшей головы (`:10431`, `:10447`). Норма в `spec/SPEC-05-contracts-and-credentials.md:197`, положительный вектор на сохранение peaks в `vectors/security-conformance.json:1376502`. |
| Проверка подписей на интервале, WIRE_DUPLICATE | `tools/seallink_verifier.py:10776` проверяет политики на границах интервала и высотах изменений, `:10858` использует h_b при отсутствии отдельного доказательства включения; `:10484` классифицирует WIRE_DUPLICATE. Вызов для Mode 2 в `:10960`, для Mode 3 в `:11156`. Каноническое требование в `spec/SPEC-05-contracts-and-credentials.md:212`; именованная проверка подписи на нескольких checkpoint в `tools/build_d19_mut_c5.py:2168`. Формула cross-handover требует исправления выше. |
| 0x0b(log_seal), история и минимальная высота | `spec/SPEC-05-contracts-and-credentials.md:105`–`:111` и `:175` задают область и строгость границы. `schemas/credential.schema.json:124` ограничивает роль, `schemas/invocation.schema.json:481` задаёт durable subject. `tools/seallink_verifier.py:8965` запрашивает историю конкретной регистрации, `:8973` записывает subject, `:9001` совмещает cutoffs через min. Запись/восстановление самых строгих значений — `:1209`, `:1365`; все известные линии проверяются в `:9333`, `:10049`; разрешённая проверка последней головы до backdated cutoff — `:10153`, контроль расходов — `:10342`; проверка граничного равенства — `:21852`. Векторы для передачи области действия и истёкшего имени приведены в `tools/build_draft20_suite.py:1001`, `:1030`. |
| Реестры и ADR | `registry/opreturn-actions.json:263` задаёт действие LOG_CHECKPOINT, `registry/object-types.json:432` задаёт тип fraud proof, коды исходов в `registry/refusal-codes.json:67` и `:72`. `decisions/ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md:33`–`:35` описывает механизмы Mode 2/3/4 и pin. Полноту соответствия математических формул сам факт регистрации типа не устанавливает. |

Отдельного теста, достигающего каждой комбинации pin, промежуточной эпохи, орфанного блока и восстановления журнала, эта приёмка не выполняла. Воспроизведённый на положительных векторах результат относится к состоянию Python FencedJournal, а не к независимо запущенной сети Namecoin.
