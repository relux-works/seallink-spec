mod headers;
mod log;
mod log_fraud;
mod tracked;
pub use tracked::{
    check_denial, check_denial_with_journal, tracked, tracked_with_journal, verified_head,
    verify_smt,
};
mod tx;

use crate::constraints::validate_schema;
use crate::ledger::{compile, decode_frame, parse_name};
use crate::wire::{decode, hex, jcs, sha};
use crate::Decision;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use tx::{hash160, Tx};

// A synchronous verification may enter the log verifier several times (for example
// once per notary). Each thread owns its current top-level call and nested entries
// inherit its remaining budget. Dropping the guard also restores it after a panic.
thread_local! { static WALK_REMAINING: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) }; }
pub fn with_walk_budget<T>(limit: u64, verify: impl FnOnce() -> T) -> T {
    if WALK_REMAINING.get().is_some() {
        return verify();
    }
    struct Scope;
    impl Drop for Scope {
        fn drop(&mut self) {
            WALK_REMAINING.set(None);
        }
    }
    WALK_REMAINING.set(Some(limit));
    let _scope = Scope;
    verify()
}
fn consume_walk_step() -> Result<()> {
    if let Some(left) = WALK_REMAINING.get() {
        WALK_REMAINING.set(Some(left.checked_sub(1).ok_or("CHAIN_FRAME_INVALID")?));
    }
    Ok(())
}
const INVALID: &str = "TICKET_PROOF_INVALID";
type Result<T> = std::result::Result<T, &'static str>;
fn check(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(INVALID)
    }
}
fn integer(v: &Value) -> Result<u64> {
    v.as_u64().ok_or(INVALID)
}
fn arr(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().ok_or(INVALID)
}
fn bytes(v: &Value) -> Result<Vec<u8>> {
    decode(v.as_str().ok_or(INVALID)?).map_err(|_| INVALID)
}
fn dsha(b: &[u8]) -> [u8; 32] {
    sha(&sha(b))
}
fn display_hash(mut hash: [u8; 32]) -> String {
    hash.reverse();
    hex(&hash)
}
fn schema(name: &str, v: &Value) -> Result<bool> {
    let reference = format!("schemas/profile-artifact.schema.json#/$defs/{name}");
    validate_schema(&reference, v).map_err(|_| "schema validator unavailable")
}
fn fold(mut cur: [u8; 32], mut index: u64, branch: &Value) -> Result<[u8; 32]> {
    let siblings = arr(branch)?;
    check(siblings.len() <= 32 && index < (1u64 << siblings.len()))?;
    for s in siblings {
        let mut sib: [u8; 32] = bytes(s)?.try_into().map_err(|_| INVALID)?;
        sib.reverse();
        let mut pair = [0u8; 64];
        if index & 1 != 0 {
            check(sib != cur)?;
            pair[..32].copy_from_slice(&sib);
            pair[32..].copy_from_slice(&cur);
        } else {
            pair[..32].copy_from_slice(&cur);
            pair[32..].copy_from_slice(&sib);
        }
        index >>= 1;
        cur = dsha(&pair);
    }
    Ok(cur)
}

fn check_name_value(raw: &str, owner: &Value) -> Result<()> {
    if raw.is_empty() {
        return Ok(());
    }
    let value: Value = serde_json::from_str(raw).map_err(|_| INVALID)?;
    check(raw.len() <= 520 && jcs(&value) == raw.as_bytes())?;
    check(
        validate_schema("schemas/name-value.schema.json", &value)
            .map_err(|_| "schema validator unavailable")?,
    )?;
    let mut keys = BTreeSet::new();
    let mut pins = BTreeSet::new();
    for k in owner
        .get("pk")
        .into_iter()
        .chain(owner["pks"].as_array().into_iter().flatten())
    {
        check(keys.insert(k.as_str().and_then(|s| s.get(2..)).ok_or(INVALID)?))?;
    }
    if let Some(k) = value["nostr"]
        .as_str()
        .or_else(|| value.pointer("/nostr/names/_").and_then(Value::as_str))
    {
        check(keys.insert(k))?;
    }
    for role in ["grant", "cred", "notary", "release"] {
        if let Some(pin) = value["link"].get(role) {
            if let Some(k) = pin.as_str() {
                check(keys.insert(k))?;
            } else {
                check(pins.insert(pin["p"].as_str().ok_or(INVALID)?))?;
            }
        }
    }
    for k in keys {
        check(!pins.contains(hex(&sha(&jcs(&json!({"m":1,"pks":[k]})))).as_str()))?;
    }
    Ok(())
}

fn inclusion(coinbase: &Tx, tx: &Tx, raw: &[u8], header: &[u8], update: &Value) -> Result<()> {
    let inputs = &coinbase.vin;
    check(inputs.len() == 1 && inputs[0].hash == [0; 32] && inputs[0].index == u32::MAX)?;
    check(inputs[0].witness.len() == 1 && inputs[0].witness[0].len() == 32)?;
    let depth = arr(&update["coinbase_merkle_branch"])?.len();
    check(
        depth > 0
            && ["txid_branch", "wtxid_branch", "wtxid_coinbase_branch"]
                .iter()
                .all(|k| update[*k].as_array().is_some_and(|a| a.len() == depth)),
    )?;
    let ix = integer(&update["tx_index"])?;
    check(
        ix >= 1
            && fold(
                dsha(&coinbase.stripped),
                0,
                &update["coinbase_merkle_branch"],
            )?[..]
                == header[36..68],
    )?;
    check(fold(dsha(&tx.stripped), ix, &update["txid_branch"])?[..] == header[36..68])?;
    let wroot = fold(dsha(raw), ix, &update["wtxid_branch"])?;
    check(fold([0; 32], 0, &update["wtxid_coinbase_branch"])? == wroot)?;
    let commit = coinbase
        .vout
        .iter()
        .rev()
        .map(|o| o.script)
        .find(|s| s.len() >= 38 && s.starts_with(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]))
        .ok_or(INVALID)?;
    let mut preimage = wroot.to_vec();
    preimage.extend(inputs[0].witness[0]);
    check(commit[6..38] == dsha(&preimage))
}

struct NameState {
    cursor: Value,
    spk: Vec<u8>,
    policy: Value,
    tx_index: Option<u64>,
    authors: Vec<bool>,
}
impl NameState {
    fn new(i: &Value, page: &Value) -> Result<Self> {
        let cursor = i["expected_cursor"].clone();
        let policy = if !cursor.is_null() {
            &cursor["owner_policy"]
        } else {
            &i["expected_owner_policy"]
        };
        if policy["kind"] == "branch" || i["expected_owner_policy"]["kind"] == "branch" {
            return Err("CHAIN_SCRIPT_UNSUPPORTED");
        }
        let spk = compile(policy).map_err(|_| INVALID)?.0;
        if !cursor.is_null() {
            check(
                schema("NameHistoryCursor", &cursor)?
                    && integer(&cursor["registration_height"])? <= integer(&cursor["height"])?,
            )?;
            for key in ["txid", "vout", "height"] {
                check(page[format!("cursor_{key}")] == cursor[key])?;
            }
            if let Some(owner) = page.get("cursor_owner_policy") {
                check(compile(owner).map_err(|_| INVALID)?.0 == spk)?;
            }
        } else {
            check(
                [
                    "cursor_txid",
                    "cursor_height",
                    "cursor_vout",
                    "cursor_owner_policy",
                ]
                .iter()
                .all(|k| page.get(*k).is_none()),
            )?;
        }
        let policy = policy.clone();
        Ok(Self {
            cursor,
            spk,
            policy,
            tx_index: None,
            authors: vec![],
        })
    }
    fn update(
        &mut self,
        page: &Value,
        u: &Value,
        header: &[u8],
        expiry: u64,
        allow_rebind: bool,
    ) -> Result<()> {
        let h = integer(&u["block_height"])?;
        let ix = integer(&u["tx_index"])?;
        check(
            u["block_hash"] == display_hash(dsha(header))
                && bytes(&u["block_header_hex"])? == header,
        )?;
        let raw = bytes(&u["tx_hex"])?;
        let prev = bytes(&u["prevout_tx_hex"])?;
        let coin = bytes(&u["coinbase_tx_hex"])?;
        let tx = Tx::parse(&raw)?;
        let prev = Tx::parse(&prev)?;
        let cb = Tx::parse(&coin)?;
        check(
            tx.segwit
                && tx.version == 0x7100
                && [
                    raw.len(),
                    tx.stripped.len(),
                    cb.stripped.len(),
                    prev.stripped.len(),
                ]
                .iter()
                .all(|&n| n != 64),
        )?;
        inclusion(&cb, &tx, &raw, header, u)?;
        let mut name_outputs = tx
            .vout
            .iter()
            .enumerate()
            .filter(|(_, o)| matches!(o.script.first(), Some(0x51..=0x53)));
        let (vout, new) = name_outputs.next().ok_or(INVALID)?;
        check(name_outputs.next().is_none())?;
        let new = parse_name(new.script).map_err(|_| INVALID)?;
        check(new["name"] == page["name"])?;
        let prevhash = dsha(&prev.stripped);
        let mut name_inputs = tx.vin.iter().enumerate().filter(|(_, i)| {
            i.hash == prevhash
                && prev
                    .vout
                    .get(i.index as usize)
                    .is_some_and(|o| matches!(o.script.first(), Some(0x51..=0x53)))
        });
        let (input_index, input) = name_inputs.next().ok_or(INVALID)?;
        check(name_inputs.next().is_none())?;
        let old_out = &prev.vout[input.index as usize];
        let old = parse_name(old_out.script).map_err(|_| INVALID)?;
        let old_spk = bytes(&old["trailing_script_pubkey"])?;
        let next_spk = bytes(&new["trailing_script_pubkey"])?;
        let txid = display_hash(dsha(&tx.stripped));
        let registration = self.cursor.is_null();
        let registration_height = if registration {
            check(
                new["op"] == "NAME_FIRSTUPDATE" && old["op"] == "NAME_NEW" && next_spk == self.spk,
            )?;
            check(
                page["registration"]["txid"] == txid && page["registration"]["vout"] == vout as u64,
            )?;
            let mut commit = bytes(&new["rand"])?;
            commit.extend(page["name"].as_str().ok_or(INVALID)?.as_bytes());
            check(old["hash20"] == hex(&hash160(&commit)))?;
            h
        } else {
            let prev_h = integer(&self.cursor["height"])?;
            check(h >= prev_h && h < prev_h + expiry)?;
            if h == prev_h {
                if let Some(prev_ix) = self.tx_index {
                    check(ix > prev_ix)?;
                }
            }
            check(
                self.cursor["txid"] == display_hash(prevhash) && self.cursor["vout"] == input.index,
            )?;
            check(
                new["op"] == "NAME_UPDATE"
                    && (old["op"] == "NAME_FIRSTUPDATE" || old["op"] == "NAME_UPDATE")
                    && old["name"] == page["name"]
                    && old_spk == self.spk,
            )?;
            integer(&self.cursor["registration_height"])?
        };
        let (spending, all) = tx.verify_spend(input_index, old_out, &old_spk)?;
        if self.policy.is_null() {
            self.policy = spending;
        }
        let rotated = next_spk != self.spk;
        let authored = all && !rotated && (!registration || old_spk == self.spk);
        if authored {
            check_name_value(new["value"].as_str().ok_or(INVALID)?, &self.policy)?;
        }
        if authored || (!registration && all) {
            for output in &tx.vout {
                if !output.script.starts_with(&[0x6a]) {
                    continue;
                }
                if let Some(frame) = decode_frame(output.script).map_err(|_| INVALID)? {
                    if frame["action"] == "0x0b" {
                        let h_c = integer(&frame["h_c"])?;
                        check((registration_height..=h).contains(&h_c))?;
                    }
                    if !rotated
                        && (frame["critical_scope"] == "forward_only"
                            || (frame["action"] == "0x13" && !allow_rebind))
                    {
                        return Err("ORIGIN_STATUS_INCOMPLETE");
                    }
                }
            }
        }
        if rotated {
            self.policy = Value::Null;
        }
        self.spk = next_spk;
        self.cursor = json!({"height":h,"txid":txid,"vout":vout,"registration_height":registration_height,"owner_policy":self.policy});
        self.authors.push(authored);
        self.tx_index = Some(ix);
        Ok(())
    }
}

fn page(i: &Value) -> Result<Value> {
    let page = &i["page"];
    if !schema("Tier2NameHistoryPage", page)? {
        return Err("WIRE_MEMBER");
    }
    let network = i["pinned_network"].as_str().unwrap_or("main");
    let regtest = network == "regtest";
    let genesis = i["pinned_genesis"]
        .as_str()
        .unwrap_or("000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770");
    if (!regtest && network != "main") || page["network"] != network || page["genesis"] != genesis {
        return Err("CHAIN_MISMATCH");
    }
    if jcs(page).len() > 1_048_576 {
        return Err("WIRE_SIZE");
    }
    let updates = arr(&page["updates"])?;
    check(updates.len() as u64 <= integer(&page["limit"])?)?;
    let mut state = NameState::new(i, page)?;
    let headers = headers::validate(i, regtest)?;
    let expiry = if regtest { 30 } else { 36000 };
    for u in updates {
        let header = headers
            .by_height
            .get(&integer(&u["block_height"])?)
            .ok_or(INVALID)?;
        state.update(
            page,
            u,
            header,
            expiry,
            i["allow_unresolved_voluntary_rebind"] == true,
        )?;
    }
    let bridge = state.cursor.is_null();
    let more = page["has_more"] == true;
    let tip = integer(&headers.checkpoint["height"])?;
    if bridge {
        check(
            more && page.get("next_header_checkpoint").is_some()
                && page.get("next_cursor").is_none()
                && page.get("final_owner_policy").is_none(),
        )?;
        state.policy = Value::Null;
    } else {
        let h = integer(&state.cursor["height"])?;
        check(tip >= h)?;
        if tip >= h + expiry {
            return Err("NAME_EXPIRED");
        }
        let hint = if more {
            page.pointer("/next_cursor/owner_policy")
        } else {
            page.get("final_owner_policy")
        };
        if let Some(policy) = hint {
            check(compile(policy).map_err(|_| INVALID)?.0 == state.spk)?;
            state.policy = policy.clone();
        }
        state.cursor["owner_policy"] = state.policy.clone();
        if more {
            check(!state.policy.is_null() && page["next_cursor"] == state.cursor)?;
        }
    }
    // A fully verified last outpoint is also usable as a local cursor on a terminal page.
    // It is never accepted as a presenter-supplied next_cursor on that page.
    Ok(
        json!({"next_cursor":if !bridge && !state.policy.is_null(){state.cursor}else{Value::Null},"next_header_checkpoint":headers.checkpoint,
        "owner_authored":state.authors,"final_owner_policy":state.policy,"bridged_pre_registration":bridge}),
    )
}

pub fn run(runner: &str, i: &Value, modules: &[&str]) -> Option<Decision> {
    if runner == "log_fraud" {
        return Some(log_fraud::run(i, modules));
    }
    if runner == "log_checkpoint" {
        return Some(log::run(i, modules));
    }
    if runner != "tier2_name_history" {
        return None;
    }
    if !modules.contains(&"artifact-notarization") {
        return Some(Decision::refuse("ACTION_UNSUPPORTED"));
    }
    Some(match page(i) {
        Err("schema validator unavailable") => {
            Decision::unsupported("schema validator unavailable")
        }
        Err(code) => Decision::refuse(code),
        Ok(result) => {
            for (key, pointer) in [
                ("expect_next_cursor", "/next_cursor"),
                (
                    "expect_next_cursor_owner_policy",
                    "/next_cursor/owner_policy",
                ),
                ("expect_next_header_checkpoint", "/next_header_checkpoint"),
                ("expect_owner_authored", "/owner_authored"),
                (
                    "expect_bridged_pre_registration",
                    "/bridged_pre_registration",
                ),
            ] {
                if i.get(key)
                    .is_some_and(|want| Some(want) != result.pointer(pointer))
                {
                    return Some(Decision::unsupported(format!(
                        "postcondition mismatch: {key}"
                    )));
                }
            }
            if i.get("expect_final_owner_policy_is_none")
                .is_some_and(|v| v.as_bool() != Some(result["final_owner_policy"].is_null()))
            {
                Decision::unsupported("final owner policy postcondition mismatch")
            } else {
                Decision::admit()
            }
        }
    })
}

pub fn run_with_journal(
    runner: &str,
    i: &Value,
    modules: &[&str],
    j: &mut crate::trace::Journal,
    w: &mut crate::trace::Witness,
) -> Option<Decision> {
    (runner == "log_checkpoint").then(|| log::with_journal(i, modules, j, w))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;
    static CASES: OnceLock<Value> = OnceLock::new();
    fn fixture(id: &str) -> Value {
        let rows = CASES.get_or_init(|| {
            let input = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../vectors/security-conformance.json");
            serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(input).unwrap()))
                .unwrap()
        });
        rows["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap()["inputs"]
            .clone()
    }

    #[test]
    fn bridge_is_non_authorizing_and_requires_a_matching_checkpoint() {
        let mut input = fixture("d18-dec5-tier2-page1-pre-registration-bridge-admit");
        let outcome = page(&input).unwrap();
        assert_eq!(outcome["bridged_pre_registration"], true);
        assert!(outcome["next_cursor"].is_null());
        assert!(outcome["final_owner_policy"].is_null());
        input["page"]["next_header_checkpoint"]["epoch_start_time"] = json!(0);
        assert_eq!(page(&input).unwrap_err(), INVALID);
    }

    #[test]
    fn authenticated_checkpoint_detects_corrupt_predecessor_accumulators() {
        let good = fixture("d18-dec3-stateful-peaks-advance-admit");
        for corrupt_count in [true, false] {
            let mut bad = good.clone();
            let head = &mut bad["journal"]["initial_entries"][0]["body"];
            if corrupt_count {
                head["cumulative_entries_count"] = json!(2);
            } else {
                head["checkpoints_peaks"][0] = json!("00".repeat(32));
            }
            let (mut journal, mut witness) = crate::trace::Journal::from_seed(
                &bad["journal"],
                "main",
                bad["chain"]["genesis"].as_str().unwrap(),
            )
            .unwrap();
            let verdict = log::with_journal(&bad, &["core"], &mut journal, &mut witness);
            assert!(
                matches!(verdict,Decision::Verdict(ref v,Some(ref c)) if v=="REFUSE" && c=="LOG_COMPROMISED"),
                "{verdict:?}"
            );
            assert!(journal.is_closed(&log::subject(&bad["checkpoint"]["payload"])));
        }
    }

    #[test]
    fn unauthenticated_checkpoint_cannot_close_a_log() {
        let mut bad = fixture("d18-dec3-stateful-peaks-advance-admit");
        let id = bad["checkpoint_txid"].as_str().unwrap().to_owned();
        bad["chain"]["txs"][&id]["outputs"]
            .as_object_mut()
            .unwrap()
            .remove("0");
        bad["journal"]["initial_entries"][0]["body"]["cumulative_entries_count"] = json!(2);
        let (mut journal, mut witness) = crate::trace::Journal::from_seed(
            &bad["journal"],
            "main",
            bad["chain"]["genesis"].as_str().unwrap(),
        )
        .unwrap();
        let pos = witness.pos;
        let verdict = log::with_journal(&bad, &["core"], &mut journal, &mut witness);
        assert!(
            matches!(verdict,Decision::Verdict(ref v,Some(ref c)) if v=="REFUSE" && c=="CHAIN_FRAME_INVALID"),
            "{verdict:?}"
        );
        assert_eq!(witness.pos, pos);
    }
    #[test]
    fn nested_walks_share_one_budget() {
        with_walk_budget(2, || {
            assert_eq!(consume_walk_step(), Ok(()));
            with_walk_budget(10, || {
                assert_eq!(consume_walk_step(), Ok(()));
            });
            assert_eq!(consume_walk_step(), Err("CHAIN_FRAME_INVALID"));
        });
        with_walk_budget(1, || assert_eq!(consume_walk_step(), Ok(())));
    }
}
