//! Runners for SPEC-02 script / OP_RETURN primitives (sl-ledger), RUNNERS.md §4.1:
//!
//! * `script_parse`: `parse_name_output(bytes.fromhex(script_hex))` (SPEC-02 §2.1 / §3.2).
//! * `opreturn_decode`: `decode_opreturn(bytes.fromhex(script_hex))` (SPEC-02 §5.2).
//!
//! "Error string is refusal code": a successful parse / decode is `ADMIT`, an error is
//! `REFUSE <LedgerError.code>`.

use crate::case::Case;
use crate::outcome::Outcome;
use crate::registry::Registry;

/// Register this area's runners.
pub fn register(reg: &mut Registry) {
    reg.register("script_parse", run_script_parse);
    reg.register("opreturn_decode", run_opreturn_decode);
}

fn script(case: &Case) -> Result<Vec<u8>, Outcome> {
    case.input_hex("script_hex").ok_or_else(|| Outcome::harness_error(format!("{}: script_hex missing or not hex", case.id)))
}

// SPEC-GAP CONF-W4: a successful parse / decode is reported as ADMIT.
fn run_script_parse(case: &Case) -> Outcome {
    let s = match script(case) {
        Ok(s) => s,
        Err(o) => return o,
    };
    match sl_ledger::parse_name_output(&s) {
        Ok(ns) => Outcome::admit().with_detail(format!("{:?}", ns.op)),
        Err(e) => Outcome::refuse(e.code).with_detail(e.detail),
    }
}

fn run_opreturn_decode(case: &Case) -> Outcome {
    let s = match script(case) {
        Ok(s) => s,
        Err(o) => return o,
    };
    match sl_ledger::decode_opreturn(&s) {
        Ok(d) => Outcome::admit().with_detail(format!("{d:?}")),
        Err(e) => Outcome::refuse(e.code).with_detail(e.detail),
    }
}
