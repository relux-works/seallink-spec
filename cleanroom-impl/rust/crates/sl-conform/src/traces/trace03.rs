//! `vectors/trace-03-delegation-pool-single-use.json` — sequential trace.
//!
//! Report one [`Check`](crate::direct::Check) per asserted step / post-condition via
//! `res.check(section, id, pass, detail)`. The trace passes only when it reports at least
//! one check and all checks pass.

use crate::direct::DirectResult;
use sl_core::Value;

/// Execute the trace over the loaded vector document (stub: no checks yet).
pub fn run(doc: &Value) -> DirectResult {
    let _ = doc;
    DirectResult::default()
}
