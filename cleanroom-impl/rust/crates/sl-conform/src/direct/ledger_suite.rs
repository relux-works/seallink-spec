//! `vectors/ledger-scripts-and-opreturn.json` — Phase A: Namecoin scripts, ScriptPolicy, CSV, P2A, SLNK OP_RETURN, retargets/AuxPoW.
//!
//! Report one [`Check`](crate::direct::Check) per vector item via `res.check(section, id, pass, detail)`,
//! where `section` is the top-level key of the vector file. The suite passes only when every
//! top-level section has at least one check and all checks pass.

use crate::direct::DirectResult;
use sl_core::Value;

/// Execute the suite over the loaded vector document (stub: no checks yet).
pub fn run(doc: &Value) -> DirectResult {
    let _ = doc;
    DirectResult::default()
}
