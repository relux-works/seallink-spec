//! Shared helpers of the sequential trace executors (`vectors/trace-0N-*.json`).
//!
//! RUNNERS.md §1 gives only a one-line scope per trace; the executors derive their stages and
//! assertions from each file's own structure (SPEC-GAP CONF-TR-G1):
//!
//! * **fixtures** — every object carrying `object` plus any of `canonical_jcs`, `content_addr`,
//!   `object_id`, `signing_digest`, `schema` is checked field by field ([`check_fixtures`]);
//! * **chain patches** — `chain_patch` objects are RFC 7396 JSON merge patches applied
//!   cumulatively to the trace's chain state ([`ChainState::patch`], SPEC-GAP CONF-TR-G2);
//! * **journal writes** — `{c_before, c_after, entry}` expectations are compared with the live
//!   journal's entry at `entry.object.pos` and its commitment chain ([`check_journal_write`]);
//! * **anchors** — `opreturn_hex` / `*_txid` pairs are checked against the chain state and the
//!   decoded `SLNK` frame ([`check_anchor`]).

use crate::direct::DirectResult;
use crate::outcome::{Expected, Outcome, Verdict};
use sl_chain::{ChainView, FencedJournal, Refusal};
use sl_core::{Hash32, Map, Value};
use sl_merkle::journal::{journal_c0, journal_next_jcs};

/// `Refusal` -> `REFUSE code` with its diagnostic.
pub fn refusal(r: Refusal) -> Outcome {
    Outcome::refuse(r.code).with_detail(r.detail)
}

/// `Result` -> `ADMIT` / `REFUSE code`.
pub fn outcome_of<T>(r: &Result<T, Refusal>) -> Outcome {
    match r {
        Ok(_) => Outcome::admit(),
        Err(e) => refusal(e.clone()),
    }
}

/// The `object` member of a fixture (the fixture itself if it has none).
pub fn obj(fx: &Value) -> &Value {
    fx.get("object").unwrap_or(fx)
}

/// `true` iff `v` is a fixture wrapper (`object` plus at least one asserted hash / schema field).
pub fn is_fixture(v: &Value) -> bool {
    v.get("object").is_some() && ["canonical_jcs", "content_addr", "object_id", "signing_digest", "schema"].iter().any(|k| v.has(k))
}

fn hexs(h: &Hash32) -> String {
    sl_core::to_hex(h)
}

/// Check one fixture: `canonical_jcs == JCS(object)`, `content_addr`, `object_id`,
/// `signing_digest` (`H_tag(payload.type, payload_bytes)`) and closed-schema validity under
/// `schema` — one check per asserted field.
pub fn check_fixture(res: &mut DirectResult, section: &str, path: &str, fx: &Value) {
    let o = obj(fx);
    if let Some(want) = fx.str_of("canonical_jcs") {
        let got = sl_core::to_jcs_string(o);
        res.check(section, format!("{path}:canonical_jcs"), got == want, if got == want { String::new() } else { format!("JCS(object) differs (len {} vs {})", got.len(), want.len()) });
    }
    if let Some(want) = fx.str_of("content_addr") {
        res.eq(section, format!("{path}:content_addr"), hexs(&sl_core::content_addr(o)), want.to_string());
    }
    if let Some(want) = fx.str_of("object_id") {
        res.eq(section, format!("{path}:object_id"), hexs(&sl_core::object_id(o)), want.to_string());
    }
    if let Some(want) = fx.str_of("signing_digest") {
        res.eq(section, format!("{path}:signing_digest"), sl_core::signing_digest(o).map(|h| hexs(&h)).unwrap_or_default(), want.to_string());
    }
    if let Some(schema) = fx.str_of("schema") {
        let r = sl_core::schemas().validate(schema, o);
        res.check(section, format!("{path}:schema"), r.is_ok(), r.err().map(|e| format!("{schema}: {e}")).unwrap_or_default());
    }
}

/// Check every fixture of the document (recursively); ids are `/`-separated member paths.
/// Returns the number of fixtures found.
pub fn check_fixtures(res: &mut DirectResult, doc: &Value) -> usize {
    fn walk(res: &mut DirectResult, v: &Value, path: &str, n: &mut usize) {
        if is_fixture(v) {
            *n += 1;
            check_fixture(res, "fixtures", path, v);
        }
        match v {
            Value::Object(m) => {
                for (k, x) in m.iter() {
                    if k == "object" && is_fixture(v) {
                        continue;
                    }
                    walk(res, x, &format!("{path}/{k}"), n);
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    walk(res, x, &format!("{path}/{i}"), n);
                }
            }
            _ => {}
        }
    }
    let mut n = 0;
    walk(res, doc, "", &mut n);
    n
}

/// RFC 7396 JSON merge patch (`null` removes a member; non-object patch values replace).
// SPEC-GAP CONF-TR-G2
pub fn merge_patch(target: &mut Value, patch: &Value) {
    let Value::Object(p) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    let Value::Object(t) = target else { unreachable!() };
    for (k, v) in p.iter() {
        if v.is_null() {
            t.remove(k);
            continue;
        }
        match t.get_mut(k) {
            Some(existing) if v.is_object() => merge_patch(existing, v),
            _ => {
                let mut fresh = Value::Null;
                merge_patch(&mut fresh, v);
                t.insert(k.clone(), fresh);
            }
        }
    }
}

/// A trace's mutable chain state (`ChainViewSnapshot`) and its typed view.
#[derive(Clone, Debug)]
pub struct ChainState {
    pub raw: Value,
    pub view: ChainView,
}

impl ChainState {
    pub fn new(raw: &Value) -> ChainState {
        ChainState { raw: raw.clone(), view: ChainView::from_value(raw) }
    }
    /// Apply a `chain_patch` (cumulative).
    pub fn patch(&mut self, p: &Value) {
        merge_patch(&mut self.raw, p);
        self.view = ChainView::from_value(&self.raw);
    }
    /// Chain state with a patch applied, without changing `self`.
    pub fn patched(&self, p: &Value) -> ChainState {
        let mut c = self.clone();
        c.patch(p);
        c
    }
}

/// `c(0..=n)` of the journal's entries (`c(0) = H_tag("seallink-journal/1", journal_id)`).
/// Only meaningful for journals built from `pos = 0` (every entry held in memory).
pub fn commitment_chain(j: &FencedJournal) -> Vec<Hash32> {
    let mut out = vec![journal_c0(j.journal_id())];
    for e in j.entries() {
        let prev = *out.last().expect("non-empty");
        out.push(journal_next_jcs(&prev, &sl_core::to_jcs(e)));
    }
    out
}

/// Check a `{c_before, c_after, entry}` journal-write expectation against the live journal:
/// the entry at `entry.object.pos` equals the expected object (JCS), `c_before = c(pos-1)`,
/// `c_after = c(pos)`, and the fixture is self-consistent
/// (`H_tag("seallink-journal/1", c_before || canonical_jcs) == c_after`).
pub fn check_journal_write(res: &mut DirectResult, section: &str, id: &str, j: &FencedJournal, jw: &Value) {
    let Some(entry_fx) = jw.get("entry") else {
        res.fail(section, format!("{id}:entry"), "journal write without entry");
        return;
    };
    let want = obj(entry_fx);
    let (Some(cb), Some(ca)) = (jw.str_of("c_before"), jw.str_of("c_after")) else {
        res.fail(section, format!("{id}:commitments"), "journal write without c_before / c_after");
        return;
    };
    if let (Some(b), Some(jcs)) = (sl_core::hex32(cb), entry_fx.str_of("canonical_jcs")) {
        res.eq(section, format!("{id}:fixture_chain"), hexs(&journal_next_jcs(&b, jcs.as_bytes())), ca.to_string());
    }
    let Some(pos) = want.u64_of("pos").filter(|p| *p >= 1) else {
        res.fail(section, format!("{id}:pos"), "expected entry without pos");
        return;
    };
    res.eq(section, format!("{id}:journal_id"), want.str_of("journal_id").map(String::from), Some(hexs(j.journal_id())));
    let got = j.entries().get(pos as usize - 1);
    res.check(
        section,
        format!("{id}:entry@{pos}"),
        got.is_some_and(|g| g.to_jcs() == want.to_jcs()),
        match got {
            None => format!("journal holds {} entries, expected one at pos {pos}", j.entries().len()),
            Some(g) if g.to_jcs() != want.to_jcs() => format!("got {}", g.to_jcs_string()),
            Some(_) => String::new(),
        },
    );
    let chain = commitment_chain(j);
    res.eq(section, format!("{id}:c_before"), chain.get(pos as usize - 1).map(hexs), Some(cb.to_string()));
    res.eq(section, format!("{id}:c_after"), chain.get(pos as usize).map(hexs), Some(ca.to_string()));
}

/// Check that the journal's live head equals the folded commitment chain (a write did not
/// leave the witness / store head out of step).
pub fn check_head(res: &mut DirectResult, section: &str, id: &str, j: &FencedJournal) {
    let chain = commitment_chain(j);
    res.eq(section, format!("{id}:head"), j.commitment().map(|c| hexs(&c)), chain.last().map(hexs));
    res.check(section, format!("{id}:continuity"), j.check_continuity().is_ok(), j.check_continuity().err().map(|e| e.to_string()).unwrap_or_default());
}

/// Decode an `OP_RETURN` script hex into `(action, commitment)` of its `SLNK` frame.
pub fn decode_frame_hex(hex: &str) -> Option<(u8, Hash32)> {
    let b = sl_core::from_hex(hex)?;
    match sl_ledger::opreturn::decode_opreturn(&b).ok()? {
        sl_ledger::opreturn::OpReturnDecode::Slnk(f) => Some((f.action(), f.commitment()?)),
        _ => None,
    }
}

/// `(action, commitment)` of the `SLNK` frame carried by transaction `txid` in the view.
pub fn tx_frame(view: &ChainView, txid: &str) -> Option<(u8, Hash32)> {
    let tx = view.tx(txid)?;
    let lf = sl_chain::slnk_frame(tx).ok()??;
    Some((lf.frame.action(), lf.frame.commitment()?))
}

/// Txid of the confirmed transaction carrying an `SLNK` frame `(action, commitment)`.
pub fn find_anchor(view: &ChainView, action: u8, commitment: &Hash32) -> Option<String> {
    let mut hits: Vec<String> = view.txs().filter(|t| view.is_confirmed(t)).filter(|t| tx_frame(view, &t.txid) == Some((action, *commitment))).map(|t| t.txid.clone()).collect();
    hits.sort();
    hits.into_iter().next()
}

/// Raw `opreturn_hex` of transaction `txid` in a chain-state snapshot.
pub fn raw_opreturn<'a>(chain_raw: &'a Value, txid: &str) -> Option<&'a str> {
    chain_raw.get("txs")?.get(txid)?.str_of("opreturn_hex")
}

/// Check a frame: the snapshot transaction `txid` carries exactly `opreturn_hex` (when given)
/// and its decoded `SLNK` frame is `(action, commitment)` (confirmed or not).
pub fn check_frame(res: &mut DirectResult, section: &str, id: &str, chain: &ChainState, txid: &str, opreturn_hex: Option<&str>, (action, commitment): (u8, &Hash32)) {
    if let Some(h) = opreturn_hex {
        res.eq(section, format!("{id}:opreturn_hex"), raw_opreturn(&chain.raw, txid).map(String::from), Some(h.to_string()));
        res.eq(section, format!("{id}:opreturn_frame"), decode_frame_hex(h).map(|(a, c)| (a, hexs(&c))), Some((action, hexs(commitment))));
    }
    res.eq(section, format!("{id}:frame"), tx_frame(&chain.view, txid).map(|(a, c)| (a, hexs(&c))), Some((action, hexs(commitment))));
}

/// Check an anchor: [`check_frame`] plus confirmation of `txid` on the active chain.
pub fn check_anchor(res: &mut DirectResult, section: &str, id: &str, chain: &ChainState, txid: &str, opreturn_hex: Option<&str>, frame: (u8, &Hash32)) {
    check_frame(res, section, id, chain, txid, opreturn_hex, frame);
    let confirmed = chain.view.tx(txid).is_some_and(|t| chain.view.is_confirmed(t));
    res.check(section, format!("{id}:confirmed"), confirmed, if confirmed { String::new() } else { format!("{txid} not confirmed in the chain state") });
}

/// The expected outcome of a trace item from `(verdict_key, refusal_key)` members.
pub fn expected(v: &Value, verdict_key: &str, refusal_key: &str) -> Option<Expected> {
    Expected::from_members(v, verdict_key, refusal_key)
}

/// Record `got` against the item's `expected_verdict` / `expected_refusal`.
pub fn check_outcome(res: &mut DirectResult, section: &str, id: &str, item: &Value, got: &Outcome) {
    match expected(item, "expected_verdict", "expected_refusal") {
        Some(want) => res.check(section, format!("{id}:verdict"), want.matches(got), if want.matches(got) { String::new() } else { format!("want {want}, got {got} ({})", got.detail) }),
        None => res.fail(section, format!("{id}:verdict"), "item without expected_verdict"),
    }
}

/// Record `got == REFUSE code`.
pub fn check_refusal(res: &mut DirectResult, section: &str, id: &str, want: Option<&str>, got: &Outcome) {
    let w = Expected { verdict: Verdict::Refuse, refusal: want.map(String::from) };
    res.check(section, id.to_string(), w.matches(got), if w.matches(got) { String::new() } else { format!("want {w}, got {got} ({})", got.detail) });
}

/// Validate `v` against a schema reference (e.g. `profile_args_schema`).
pub fn check_schema(res: &mut DirectResult, section: &str, id: &str, schema: &str, v: &Value) {
    let r = sl_core::schemas().validate(schema, v);
    res.check(section, id.to_string(), r.is_ok(), r.err().map(|e| format!("{schema}: {e}")).unwrap_or_default());
}

/// Final pass over a trace result: passing checks carry no diagnostic.
pub fn finish(mut res: DirectResult) -> DirectResult {
    for c in res.checks.iter_mut().filter(|c| c.pass) {
        c.detail.clear();
    }
    res
}

/// The trace document header: `suite` is the vector file stem and `version` the implemented
/// specification version.
pub fn check_header(res: &mut DirectResult, doc: &Value, stem: &str) {
    res.eq("header", "suite", doc.str_of("suite").map(String::from), Some(stem.to_string()));
    res.eq("header", "version", doc.str_of("version").map(String::from), Some(SPEC_VERSION.to_string()));
}

/// The implemented specification version.
pub const SPEC_VERSION: &str = "1.0.0-draft.16";

/// Hex of a hash.
pub fn hex(h: &Hash32) -> String {
    hexs(h)
}

/// `content_addr` hex of a value.
pub fn ca_hex(v: &Value) -> String {
    hexs(&sl_core::content_addr(v))
}

/// `object_id` hex of a value.
pub fn oid_hex(v: &Value) -> String {
    hexs(&sl_core::object_id(v))
}

/// Verify a receipt envelope as a standalone signed object: wire pipeline
/// (`seallink-receipt/1`) and signature under the pinned `executor.key`.
pub fn verify_receipt_signature(receipt_env: &Value, executor_key: &str, wire: &sl_wire::WireOptions) -> Result<(), String> {
    sl_wire::verify_wire_value(receipt_env, &wire.clone().expect_type("seallink-receipt/1")).map_err(|e| format!("receipt wire: {}", e.code))?;
    let pinned = sl_crypto::Policy::single_key(None, executor_key, None);
    sl_crypto::verify_envelope(receipt_env, Some(&pinned), &sl_crypto::SetOpts::default()).map(|_| ()).map_err(|c| format!("receipt signature: {}", c.as_str()))
}

#[cfg(test)]
mod tests {
    /// Diagnostic listing of every check of every trace (`SL_TRACE_FILTER` = suite substring,
    /// `SL_TRACE_FAILS_ONLY` = only failing checks).
    #[test]
    #[ignore]
    fn dump_trace_checks() {
        let filter = std::env::var("SL_TRACE_FILTER").unwrap_or_default();
        let fails_only = std::env::var_os("SL_TRACE_FAILS_ONLY").is_some();
        for s in crate::direct::DIRECT_SUITES.iter().filter(|s| s.kind == crate::direct::DirectKind::Trace && s.name.contains(&filter)) {
            let doc = sl_core::load_vector(s.name).expect("trace");
            let r = (s.run)(&doc);
            println!("## {} ({} checks, {} failing)", s.name, r.checks.len(), r.checks.iter().filter(|c| !c.pass).count());
            for c in r.checks.iter().filter(|c| !fails_only || !c.pass) {
                println!("{} [{}] {} {}", if c.pass { "ok  " } else { "FAIL" }, c.section, c.id, c.detail);
            }
        }
    }
}
