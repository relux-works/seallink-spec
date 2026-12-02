use super::{
    log::*,
    log_fraud::{smt, verify_batch},
};
use crate::trace::{Journal, Witness};
use crate::wire::validate;
use serde_json::{json, Value};

fn seeded(i: &Value) -> R<(Journal, Witness)> {
    let default = json!({"journal_id":"00".repeat(32)});
    Journal::from_seed(
        i.get("journal").unwrap_or(&default),
        i["chain"]["network"].as_str().unwrap_or("main"),
        i["chain"]["genesis"].as_str().unwrap_or(""),
    )
    .map_err(Into::into)
}
pub fn verify_smt(proof: &Value, payload: &Value, key: &Value) -> R<()> {
    smt(proof, payload, key)
}

struct Session<'a> {
    journal: &'a mut Journal,
    witness: &'a mut Witness,
    modules: &'a [&'a str],
    budget: u64,
}
impl Session<'_> {
    fn head_with_membership(&mut self, i: &Value, proven_ancestor: bool) -> R<Value> {
        let mut ctx = Context {
            input: i,
            chain: &i["chain"],
            modules: self.modules,
            depth: i["required_depth"]
                .as_u64()
                .unwrap_or(1)
                .max(i["operator_min_depth"].as_u64().unwrap_or(1))
                .max(1),
            budget: self.budget,
            proven_ancestor,
            journal: self.journal,
            witness: self.witness,
        };
        let (mut head, ids) = ctx.verify()?;
        self.budget = ctx.budget;
        head["valid_log_ids"] = json!(ids);
        if i["is_head"] != false
            && (head["terminal"] != true || head.get("handover_next_policy").is_some())
        {
            if let Some(max) = i["heartbeat_max_blocks"].as_u64() {
                if n(&i["chain"]["tip_height"])? - n(&head["confirmed_height"])? > max {
                    return Err("CRED_WINDOW_CLOSED".into());
                }
            }
        }
        Ok(head)
    }

    fn head(&mut self, i: &Value) -> R<Value> {
        self.head_with_membership(i, false)
    }
    fn ancestor(
        &mut self,
        i: &Value,
        ctx: &Value,
        head_cp: &Value,
        head: &Value,
        cp: &Value,
        cp_id: &Value,
        proof: &Value,
    ) -> R<Value> {
        let p = &cp["payload"];
        let head_p = &head_cp["payload"];
        if cp_id == &head["checkpoint_txid"] {
            require(cp == head_cp)?;
            return Ok(head.clone());
        }
        require(
            head["valid_log_ids"]
                .as_array()
                .is_some_and(|ids| ids.contains(&p["log_id"])),
        )?;
        let predecessors = ctx["predecessor_chain"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut args = i.clone();
        args["checkpoint"] = cp.clone();
        args["checkpoint_txid"] = cp_id.clone();
        args["is_head"] = json!(false);
        args.as_object_mut().ok_or(FRAME)?.remove("expected_log_id");
        if p["log_id"] == head["log_id"] {
            let seq = n(&p["seq"])?;
            let max = n(&head["max_seq"])?;
            require(seq < max)?;
            included(
                proof,
                seq,
                max - 1,
                &json!(state_id(p)),
                &head_p["checkpoints_root"],
            )?;
            args["predecessor_chain"] = json!(predecessors);
        } else {
            let index = predecessors
                .iter()
                .position(|v| v["checkpoint"]["payload"]["log_id"] == p["log_id"])
                .ok_or(FRAME)?;
            let terminal = &predecessors[index];
            if cp_id != &terminal["checkpoint_txid"] {
                let tp = &terminal["checkpoint"]["payload"];
                let seq = n(&p["seq"])?;
                let max = n(&tp["seq"])?;
                require(seq < max)?;
                included(
                    proof,
                    seq,
                    max - 1,
                    &json!(state_id(p)),
                    &tp["checkpoints_root"],
                )?;
            } else {
                require(cp == &terminal["checkpoint"])?;
            }
            args["predecessor_chain"] = json!(&predecessors[index + 1..]);
        }
        let h = self.head_with_membership(&args, true)?;
        require(n(&h["confirmed_height"])? <= n(&head["confirmed_height"])?)?;
        Ok(h)
    }
    fn denial(
        &mut self,
        i: &Value,
        ctx: &Value,
        head_cp: &Value,
        head: &Value,
        proof: &Value,
        key: &Value,
        rec: &Value,
        inc: &Value,
    ) -> R<()> {
        let hp = &head_cp["payload"];
        smt(proof, hp, key)?;
        if proof["state"] == "absent" {
            require(rec.is_null() && inc.is_null())?;
            return Ok(());
        }
        require(!rec.is_null() && proof["value"] == digest(rec))?;
        validate(rec, self.modules)?;
        let p = &rec["payload"];
        let allowed = head["valid_log_ids"].as_array().ok_or(FRAME)?;
        require(
            allowed.contains(&p["log_id"])
                && p["network"] == hp["network"]
                && p["genesis"] == hp["genesis"]
                && p["role"] == hp["role"]
                && p["issuer"]["name"] == hp["issuer"]["name"]
                && p["issuer"]["registration"] == hp["issuer"]["registration"]
                && p["denial_key"] == *key,
        )?;
        let kind = match s(&p["type"])? {
            "seallink-log-revocation/1" => 2,
            "seallink-log-reinstatement/1" => 3,
            _ => return Err(FRAME.into()),
        };
        let h = if inc.is_null() {
            n(&head["confirmed_height"])?
        } else {
            let cp = &inc["checkpoint"];
            require(cp["payload"]["log_id"] == p["log_id"])?;
            let authenticated = self.ancestor(
                i,
                ctx,
                head_cp,
                head,
                cp,
                &inc["checkpoint_txid"],
                &inc["checkpoints_proof"],
            )?;
            verify_batch(&cp["payload"], &inc["batch_proof"], rec, kind)?;
            n(&authenticated["confirmed_height"])?
        };
        crate::name::issuer(i, rec, s(&p["role"])?, h, self.modules)?;
        if kind == 2 || i["allow_reinstatement"] == false {
            return Err("LOG_ENTRY_REVOKED".into());
        }
        Ok(())
    }
}

fn head_input(i: &Value, ctx: &Value, cp: &Value, id: &Value) -> Value {
    let mut args = i.clone();
    args["checkpoint"] = cp.clone();
    args["checkpoint_txid"] = id.clone();
    args["is_head"] = json!(true);
    if let Some(hops) = ctx.get("predecessor_chain") {
        args["predecessor_chain"] = hops.clone();
    }
    args
}
pub fn verified_head(i: &Value, modules: &[&str]) -> R<Value> {
    let (mut j, mut w) = seeded(i)?;
    Session {
        journal: &mut j,
        witness: &mut w,
        modules,
        budget: i["max_total_0x14_steps"].as_u64().unwrap_or(16384),
    }
    .head(i)
}
pub fn check_denial(
    i: &Value,
    head_cp: &Value,
    head_txid: &str,
    proof: &Value,
    key: &Value,
    record: &Value,
    inclusion: &Value,
    modules: &[&str],
) -> R<()> {
    let (mut j, mut w) = seeded(i)?;
    check_denial_with_journal(
        i, head_cp, head_txid, proof, key, record, inclusion, modules, &mut j, &mut w,
    )
}
pub fn check_denial_with_journal(
    i: &Value,
    head_cp: &Value,
    head_txid: &str,
    proof: &Value,
    key: &Value,
    record: &Value,
    inclusion: &Value,
    modules: &[&str],
    j: &mut Journal,
    w: &mut Witness,
) -> R<()> {
    let mut session = Session {
        journal: j,
        witness: w,
        modules,
        budget: i["max_total_0x14_steps"].as_u64().unwrap_or(16384),
    };
    let args = head_input(i, i, head_cp, &json!(head_txid));
    let head = session.head(&args)?;
    session.denial(i, i, head_cp, &head, proof, key, record, inclusion)
}
pub fn tracked_with_journal(
    i: &Value,
    env: &Value,
    role: &str,
    modules: &[&str],
    j: &mut Journal,
    w: &mut Witness,
) -> R<u64> {
    let ctx = &i["log_ctx"];
    let cp = &ctx["checkpoint"];
    let p = &env["payload"];
    let subject = json!({"subject_kind":"log","log_id":p["log_id"],"role":role});
    if j.is_closed(&subject) {
        return Err(BAD.into());
    }
    require(!cp.is_null())?;
    let issuer = &p[if role == "notary" { "notary" } else { "issuer" }];
    let issuance = &cp["payload"];
    require(
        issuance["role"] == role
            && issuance["log_id"] == p["log_id"]
            && issuance["issuer"]["name"] == issuer["name"]
            && issuance["issuer"]["registration"] == issuer["registration"],
    )?;
    let head_cp = ctx.get("head_checkpoint").unwrap_or(cp);
    let head_txid = ctx
        .get("head_checkpoint_txid")
        .unwrap_or(&ctx["checkpoint_txid"]);
    require(head_cp["payload"]["role"] == role)?;
    let mut session = Session {
        journal: j,
        witness: w,
        modules,
        budget: i["max_total_0x14_steps"].as_u64().unwrap_or(16384),
    };
    let args = head_input(i, ctx, head_cp, head_txid);
    let head = session.head(&args)?;
    let origin = session.ancestor(
        i,
        ctx,
        head_cp,
        &head,
        cp,
        &ctx["checkpoint_txid"],
        &ctx["checkpoints_proof"],
    )?;
    verify_batch(issuance, &ctx["batch_proof"], env, 1)?;
    let prefix = match role {
        "notary" => "act",
        "release" => "rel",
        "cred" => "cred",
        _ => return Err(FRAME.into()),
    };
    let key = json!(format!("{prefix}:{}|*", digest(p)));
    session.denial(
        i,
        ctx,
        head_cp,
        &head,
        &ctx["smt_proof"],
        &key,
        &ctx["state_record"],
        &ctx["state_record_inclusion"],
    )?;
    n(&origin["confirmed_height"])
}
pub fn tracked(i: &Value, env: &Value, role: &str, modules: &[&str]) -> R<u64> {
    let (mut j, mut w) = seeded(i)?;
    tracked_with_journal(i, env, role, modules, &mut j, &mut w)
}
