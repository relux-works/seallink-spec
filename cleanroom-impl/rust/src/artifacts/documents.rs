use super::{
    checkpoint::{self, anchor, chain_match, depth, ensure, FRAME, R},
    primitives::*,
};
use crate::wire::{hex, jcs, sha};
use crate::{grants::Journal, identity, ledger, origin, wire, Outcome};
use serde_json::{json, Value as V};

pub fn same_actor(a: &V, b: &V) -> bool {
    a["name"].is_string()
        && a["registration"].is_object()
        && a["name"] == b["name"]
        && a["registration"] == b["registration"]
}
pub fn digest(v: &V) -> String {
    hex(&sha(&jcs(v)))
}
pub fn batch(proof: &V, leaf: &Hash, expected: &V) -> R<()> {
    ensure(
        hash(&proof["leaf_digest"]) == Some(*leaf) && &proof["root"] == expected,
        FRAME,
    )?;
    let mut h = wire::tagged("seallink-merkle-leaf/1", leaf);
    let steps = proof["steps"].as_array().ok_or(FRAME)?;
    ensure(steps.len() <= 16, FRAME)?;
    for step in steps {
        let sib = hash(&step["hash"]).ok_or(FRAME)?;
        h = match step["side"].as_str() {
            Some("L") => pair("seallink-merkle-node/1", &sib, &h),
            Some("R") => pair("seallink-merkle-node/1", &h, &sib),
            _ => return Err(FRAME),
        };
    }
    ensure(hash(expected) == Some(h), FRAME)
}
pub fn option_journal(i: &V) -> R<Option<Journal>> {
    i.get("journal")
        .filter(|v| !v.is_null())
        .map(|v| {
            Journal::from_seed(
                v,
                i["chain"]["network"].as_str().ok_or("CHAIN_MISMATCH")?,
                i["chain"]["genesis"].as_str().ok_or("CHAIN_MISMATCH")?,
            )
        })
        .transpose()
}
fn origin_code(e: Outcome) -> &'static str {
    match e {
        Outcome::Refuse(ref c) => match c.as_str() {
            "ORIGIN_UNVERIFIED" => "ORIGIN_UNVERIFIED",
            "ORIGIN_BINDING_INVALID" => "ORIGIN_BINDING_INVALID",
            "ORIGIN_STATUS_INCOMPLETE" => "ORIGIN_STATUS_INCOMPLETE",
            "SUBJECT_ENDED" => "SUBJECT_ENDED",
            "WIRE_SIGNATURE" => "WIRE_SIGNATURE",
            _ => "unsupported origin verdict",
        },
        _ => "unsupported origin verification",
    }
}
fn actor(i: &V, pin: &V, at: Option<u64>, forbid: bool) -> R<()> {
    let r = identity::resolve(
        i,
        pin["name"].as_str().ok_or("WIRE_MEMBER")?,
        &pin["registration"],
        &pin["owner_policy"],
        at,
    )?;
    if r.origin.is_some() {
        origin::actor(i, pin, r.origin.as_deref(), at, forbid).map_err(origin_code)?
    }
    Ok(())
}
pub(super) fn issuer(i: &V, pin: &V, obj: &V, role: &str, h: u64, live: bool) -> R<()> {
    let mut opts = i.clone();
    if let Some(bundle) = i.get("issuer_origin_bundle") {
        opts["origin_bundle"] = bundle.clone();
    }
    actor(&opts, pin, if live { None } else { Some(h) }, false)?;
    if live {
        let res = identity::resolve(
            &opts,
            pin["name"].as_str().ok_or("WIRE_MEMBER")?,
            &pin["registration"],
            &pin["owner_policy"],
            None,
        )?;
        let policy = identity::role(&opts, &res, role, &pin["role_policy"])?;
        ensure(policy == obj["signatures"]["policy"], "WIRE_SIGNATURE")?;
    }
    identity::issuer(&opts, pin, obj, role, h)
}
pub fn check_denial(
    i: &V,
    proof: &V,
    key: &str,
    record: &V,
    inclusion: &V,
    head: &V,
    h: u64,
) -> R<()> {
    let p = &head["payload"];
    ensure(
        proof["root"] == p["denials_root"]
            && smt_proof(proof, key, &smt_defaults()) == hash(&p["denials_root"]),
        FRAME,
    )?;
    if proof["state"] == "absent" {
        return Ok(());
    }
    ensure(digest(record) == proof["value"], FRAME)?;
    let rp = &record["payload"];
    let kind = rp["type"].as_str().ok_or(FRAME)?;
    let k = match kind {
        "seallink-log-revocation/1" => 2,
        "seallink-log-reinstatement/1" => 3,
        _ => return Err(FRAME),
    };
    wire::validate(record, Some(kind), i).map_err(|_| FRAME)?;
    ensure(
        rp["denial_key"] == key
            && rp["role"] == p["role"]
            && same_actor(&rp["issuer"], &p["issuer"])
            && rp["log_id"] == p["log_id"],
        FRAME,
    )?;
    let when = if inclusion.is_null() {
        h
    } else {
        let cp = &inclusion["checkpoint"];
        let cp_id = &inclusion["checkpoint_txid"];
        let mut sub = i.clone();
        sub["checkpoint"] = cp.clone();
        sub["checkpoint_txid"] = cp_id.clone();
        sub["is_head"] = json!(false);
        checkpoint::verify(&sub)?;
        let intro = &cp["payload"];
        ensure(intro["log_id"] == p["log_id"], FRAME)?;
        if cp != head {
            ensure(
                ck_proof(
                    &inclusion["checkpoints_proof"],
                    &state_id(intro).ok_or(FRAME)?,
                    intro["seq"].as_u64().ok_or(FRAME)?,
                    p["seq"]
                        .as_u64()
                        .and_then(|s| s.checked_sub(1))
                        .ok_or(FRAME)?,
                ) == hash(&p["checkpoints_root"]),
                FRAME,
            )?;
        }
        batch(
            &inclusion["batch_proof"],
            &entry(k, sha(&jcs(record))),
            &intro["batch_root"],
        )?;
        checkpoint::height(&i["chain"], checkpoint::tx(&i["chain"], cp_id)?)?
    };
    issuer(
        i,
        &rp["issuer"],
        record,
        rp["role"].as_str().ok_or(FRAME)?,
        when,
        false,
    )?;
    ensure(
        k == 3 && i["allow_reinstatement"] != false,
        "LOG_ENTRY_REVOKED",
    )
}
fn logged(i: &V, obj: &V, role: &str, pin: &V) -> R<u64> {
    let p = &obj["payload"];
    let ctx = &i["log_ctx"];
    if checkpoint::closed(&i["journal"], &p["log_id"]) {
        return Err("LOG_COMPROMISED");
    }
    let cp = &ctx["checkpoint"];
    let c = &cp["payload"];
    ensure(
        cp.is_object()
            && c["log_id"] == p["log_id"]
            && c["role"] == role
            && same_actor(&c["issuer"], pin),
        FRAME,
    )?;
    let mut sub = i.clone();
    sub["checkpoint"] = cp.clone();
    sub["checkpoint_txid"] = ctx["checkpoint_txid"].clone();
    let head = ctx.get("head_checkpoint").unwrap_or(cp);
    let head_id = ctx
        .get("head_checkpoint_txid")
        .unwrap_or(&ctx["checkpoint_txid"]);
    sub["is_head"] = json!(head == cp);
    for k in [
        "predecessor_chain",
        "prev_checkpoint",
        "prev_checkpoint_txid",
    ] {
        if let Some(x) = ctx.get(k) {
            sub[k] = x.clone();
        }
    }
    checkpoint::verify(&sub)?;
    batch(
        &ctx["batch_proof"],
        &entry(1, sha(&jcs(obj))),
        &c["batch_root"],
    )?;
    let hp = &head["payload"];
    if head != cp {
        ensure(
            hp["role"] == role
                && hp["log_id"] == c["log_id"]
                && same_actor(&c["issuer"], &hp["issuer"]),
            FRAME,
        )?;
        sub["checkpoint"] = head.clone();
        sub["checkpoint_txid"] = head_id.clone();
        sub["is_head"] = json!(true);
        if c["seq"].as_u64().and_then(|n| n.checked_add(1)) == hp["seq"].as_u64() {
            sub["prev_checkpoint"] = cp.clone();
            sub["prev_checkpoint_txid"] = ctx["checkpoint_txid"].clone();
        }
        checkpoint::verify(&sub)?;
        ensure(
            ck_proof(
                &ctx["checkpoints_proof"],
                &state_id(c).ok_or(FRAME)?,
                c["seq"].as_u64().ok_or(FRAME)?,
                hp["seq"]
                    .as_u64()
                    .and_then(|s| s.checked_sub(1))
                    .ok_or(FRAME)?,
            ) == hash(&hp["checkpoints_root"]),
            FRAME,
        )?;
    }
    let chain = &i["chain"];
    let h = checkpoint::height(chain, checkpoint::tx(chain, head_id)?)?;
    if let Some(limit) = i["heartbeat_max_blocks"].as_u64() {
        ensure(
            hp["terminal"] == true && hp.get("handover_next_policy").is_none()
                || chain["tip_height"].as_u64().ok_or(FRAME)? - h <= limit,
            "CRED_WINDOW_CLOSED",
        )?;
    }
    let prefix = match role {
        "notary" => "act",
        "release" => "rel",
        "cred" => "cred",
        _ => return Err(FRAME),
    };
    let key = format!("{prefix}:{}|*", digest(p));
    check_denial(
        i,
        &ctx["smt_proof"],
        &key,
        &ctx["state_record"],
        &ctx["state_record_inclusion"],
        head,
        h,
    )?;
    checkpoint::height(chain, checkpoint::tx(chain, &ctx["checkpoint_txid"])?)
}
pub fn verify(name: &str, i: &V) -> R<()> {
    let (role, obj, action, kind) = match name {
        "credential" => ("cred", &i["credential"], "0x09", "seallink-credential/1"),
        "notary_act" => (
            "notary",
            i.get("notary").unwrap_or(&i["notary_act"]),
            "0x04",
            "seallink-notary/1",
        ),
        "release" => ("release", &i["release"], "0x09", "seallink-release/1"),
        _ => return Err("WIRE_TYPE"),
    };
    let p = &obj["payload"];
    wire::validate(obj, Some(kind), i)?;
    if name == "credential" {
        if let Some(k) = i["supported_kinds"].as_array() {
            ensure(k.contains(&p["credential_kind"]), "WIRE_TYPE")?
        }
    }
    chain_match(i, p)?;
    let c = &i["chain"];
    if role == "release" || p["act_kind"] == "artifact-notarization" {
        let a = if role == "release" {
            &p["artifact_identity"]
        } else {
            &p["details"]["artifact_identity"]
        };
        ensure(target(a) == hash(&p["target_sha256"]), "WIRE_MEMBER")?;
    }
    if p["act_kind"] == "contract-ruling" {
        let d = &p["details"];
        ensure(p["target_sha256"] == d["contract_id"], "WIRE_MEMBER")?;
        let ids = d["disclosed_clause_indices"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        ensure(
            ids.windows(2).all(|xs| xs[0].as_u64() < xs[1].as_u64()),
            "WIRE_INTEGER",
        )?;
        if let Some(contract) = i.get("contract_obj") {
            let cp = &contract["payload"];
            chain_match(i, cp)?;
            wire::validate(contract, Some("seallink-contract/1"), i)?;
            ensure(digest(cp) == d["contract_id"], "CONTRACT_ID_MISMATCH")?;
            ensure(
                ids.iter().all(|idx| {
                    idx.as_u64().is_some_and(|n| {
                        n < cp["clause_commitments"].as_array().map_or(0, Vec::len) as u64
                    })
                }),
                "CONTRACT_TERMS_MISMATCH",
            )?;
        }
    }
    ledger::observe(i)?;
    ledger::confirmed_blocks(c)?;
    let pin = if role == "notary" {
        &p["notary"]
    } else {
        &p["issuer"]
    };
    let live = p["lifecycle"] == "revocable";
    let h = if p["lifecycle"] == "log_tracked" {
        logged(i, obj, role, pin)?
    } else {
        anchor(i, obj, &i["anchor_txid"], action)?.1
    };
    if name == "credential" {
        let s = &p["subject"];
        let at = if live { None } else { Some(h) };
        match s["mode"].as_str() {
            Some("name") => actor(i, &s["name_pin"], at, false)?,
            Some("origin") => {
                let b = &i["origin_bundle"];
                ensure(
                    !b.is_null() && digest(&b["origin"]["payload"]) == s["origin_id"],
                    "ORIGIN_UNVERIFIED",
                )?;
                let mut sub = i.clone();
                sub["historical_existence_only"] = json!(!live);
                if !live {
                    sub["at_height"] = json!(h);
                }
                match origin::run("origin_status", &sub) {
                    Some(Outcome::Value(v)) if v == "ADMIT_WARD" || v == "ADMIT_AUTONOMOUS" => {}
                    Some(e) => return Err(origin_code(e)),
                    None => return Err("unsupported origin verification"),
                }
            }
            Some("key") => {}
            _ => return Err("WIRE_MEMBER"),
        }
    }
    issuer(i, pin, obj, role, h, live)?;
    if let Some(tip) = c["tip_height"].as_u64() {
        ensure(
            tip >= p["not_before_height"].as_u64().unwrap_or(0)
                && p["not_after_height"].as_u64().is_none_or(|n| tip < n)
                && p["not_after_unix"]
                    .as_u64()
                    .is_none_or(|n| c["now"].as_u64().is_some_and(|now| now < n)),
            "CRED_WINDOW_CLOSED",
        )?;
    }
    let jid = digest(p);
    let mut journal = option_journal(i)?;
    if let Some(j) = &journal {
        ensure(
            j.state["closures"].get(&jid).is_none(),
            "CRED_REVOKED_FOR_CAUSE",
        )?
    }
    if live {
        let s = if role == "notary" {
            &p["notary_seal"]
        } else {
            &p["revocation_seal"]
        };
        match ledger::seal(c, s, depth(i)) {
            Err("SEAL_SPENT") => {
                let fund = checkpoint::tx(c, &s["txid"])?;
                let out = &fund["outputs"][s["vout"].as_u64().ok_or(FRAME)?.to_string()];
                let spender = checkpoint::tx(c, &out["spent_by_txid"])?;
                let expected = if role == "notary" { "0x05" } else { "0x0a" };
                let f = ledger::frame_in(spender)?.ok_or("SEAL_SPENT")?;
                ensure(f["action"] == expected, "SEAL_SPENT")?;
                ledger::profile_w(c, spender)?;
                if let Some(w) = i.get("withdrawal_doc") {
                    wire::validate(w, Some("seallink-credential-withdrawal/1"), i)
                        .map_err(|_| FRAME)?;
                    ensure(
                        w["credential_id"] == jid
                            && f["commitment"]
                                == hex(&wire::tagged("seallink-credential-withdrawal/1", &jcs(w))),
                        FRAME,
                    )?;
                }
                if let Some(ref mut j) = journal {
                    j.record_closure(&json!({"cause":"CRED_REVOKED_FOR_CAUSE","observed_height":c["tip_height"],"observed_at":c["now"],"subject":{"subject_kind":"credential","subject_id":jid}}))?;
                }
                return Err("CRED_REVOKED_FOR_CAUSE");
            }
            other => other?,
        }
    }
    if role == "notary" {
        if let Some(n) = i.get("expected_notary_name") {
            ensure(n == &pin["name"], "NOTARY_REQUIRED")?
        }
        if let Some(a) = i["allowed_notaries"].as_array() {
            ensure(
                a.iter()
                    .any(|e| same_actor(pin, e) && e["owner_policy"] == pin["owner_policy"]),
                "NOTARY_REQUIRED",
            )?
        }
        if let Some(binding) = i.get("expected_child_binding") {
            ensure(
                p["act_kind"] == "child-within-parent"
                    && ["parent_grant_id", "child_grant_id", "ordinal"]
                        .iter()
                        .all(|k| p["details"][*k] == binding[*k]),
                "NOTARY_REQUIRED",
            )?
        }
    }
    Ok(())
}
