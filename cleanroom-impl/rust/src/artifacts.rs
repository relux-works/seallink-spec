mod checkpoint;
mod direct;
mod documents;
mod fraud;
mod primitives;
mod ticket;
mod tier2;
use std::cell::Cell;
thread_local! {static BUDGET:Cell<u64>=const{Cell::new(16384)};}
fn charge(n: u64) -> Result<(), &'static str> {
    BUDGET.with(|cell| {
        let next = cell.get().checked_sub(n).ok_or("CHAIN_FRAME_INVALID")?;
        cell.set(next);
        Ok(())
    })
}

use crate::{Case, Outcome};
use serde_json::Value;
pub fn direct(doc: &Value) -> Vec<Case> {
    direct::run(doc)
}
pub fn run(name: &str, i: &Value) -> Option<Outcome> {
    BUDGET.with(|cell| {
        cell.set(
            i["max_total_0x14_steps"]
                .as_u64()
                .unwrap_or(16384)
                .min(16384),
        )
    });
    let result = match name {
        "log_checkpoint" => checkpoint::verify(i),
        "credential" | "release" | "notary_act" => documents::verify(name, i),
        "artifact_ticket" => ticket::verify(i),
        "log_fraud" => fraud::verify(i),
        "tier2_name_history" => tier2::verify(i),
        _ => return None,
    };
    Some(match result {
        Ok(()) => Outcome::Admit,
        Err(e) if e.starts_with("unsupported ") => Outcome::Unsupported(e.into()),
        Err(e) => Outcome::Refuse(e.into()),
    })
}

/// Apply one authenticated checkpoint to an existing chain-scoped journal.
pub fn checkpoint_step(
    i: &Value,
    journal: &mut crate::grants::Journal,
) -> Result<(), &'static str> {
    BUDGET.with(|cell| {
        cell.set(
            i["max_total_0x14_steps"]
                .as_u64()
                .unwrap_or(16384)
                .min(16384),
        )
    });
    let mut inputs = i.clone();
    inputs["journal"] = journal.seed();
    checkpoint::apply(&inputs, Some(journal))
}
