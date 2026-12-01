use super::*;

pub(super) fn append(i: &Value, j: &mut Value, kind: &str, body: &Value) -> R<()> {
    crate::grants::append_to_seed(
        j,
        strv(&i["chain"]["network"]),
        strv(&i["chain"]["genesis"]),
        kind,
        body,
    )
}
fn check_head(previous: &Value, body: &mut Value, active: bool) -> R<()> {
    let seq = num(&body["seq"]);
    let old_seq = num(&previous["seq"]);
    let sha = previous
        .get("sha256")
        .unwrap_or(&previous["manifest_sha256"]);
    if active && (seq < old_seq || (seq == old_seq && &body["manifest_sha256"] != sha)) {
        return Err("MANIFEST_ROLLBACK");
    }
    let mut removed = previous["removed_sets"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    for kind in ["auth", "devices", "card", "certs", "members"] {
        let old = &previous["sets"][kind];
        let new = &body["sets"][kind];
        let mark = removed.get(kind).and_then(Value::as_u64).unwrap_or(0);
        if let Some(n) = new["seq"].as_u64() {
            if n <= mark {
                return Err("MANIFEST_ROLLBACK");
            }
            if active && !old.is_null() {
                let o = num(&old["seq"]);
                if n < o || (n == o && old["sha256"] != new["sha256"]) {
                    return Err("MANIFEST_ROLLBACK");
                }
            }
        } else if active && old.is_object() {
            removed.insert(kind.into(), json!(mark.max(num(&old["seq"]))));
        }
    }
    body["removed_sets"] = Value::Object(removed);
    Ok(())
}
pub fn manifest(i: &Value, res: &Resolved, inline: &Value, journal: &mut Value) -> R<Value> {
    let pin = &res.value["m"];
    let addr = pin["h"].as_str().ok_or("MANIFEST_UNAVAILABLE")?;
    let chain = &i["chain"];
    let bytes = if !inline.is_null() {
        inline
    } else {
        i["manifests"]
            .get(&res.name)
            .or_else(|| i["manifests"].get(addr))
            .or_else(|| chain["manifests"].get(addr))
            .ok_or("MANIFEST_UNAVAILABLE")?
    };
    if hash(bytes) != addr
        || bytes["owner"] != res.name
        || bytes["network"] != chain["network"]
        || bytes["seq"] != pin["s"]
        || wire::validate(bytes, Some("seallink-manifest/1"), i).is_err()
    {
        return Err("MANIFEST_MISMATCH");
    }
    disjoint(
        &res.value,
        &res.update["owner_policy"],
        &bytes["role_policies"],
        bytes["service"].get("receipt_key"),
    )?;
    if !journal.is_null() {
        let scope = (strv(&chain["network"]), strv(&chain["genesis"]));
        let state = crate::grants::Journal::from_seed(journal, scope.0, scope.1)?.state;
        let key = reg_key(&res.registration);
        let old = arr(&state["manifest_heads"])
            .iter()
            .find(|v| v["name"] == res.name && v["reg_key"] == key);
        let mut b = json!({"name":res.name,"registration":res.registration,"seq":bytes["seq"],"manifest_sha256":addr,"anchoring_txid":res.update["txid"],"sets":bytes.get("sets").cloned().unwrap_or_else(||json!({}))});
        if let Some(old) = old {
            let active = old["anchoring_txid"].is_null()
                || arr(&res.lineage["updates"])
                    .iter()
                    .any(|u| u["txid"] == old["anchoring_txid"]);
            check_head(old, &mut b, active)?;
            if old["anchoring_txid"] == b["anchoring_txid"]
                && old["seq"] == b["seq"]
                && old["sha256"] == addr
            {
                return Ok(bytes.clone());
            }
        }
        if i["record_head"] != false {
            append(i, journal, "manifest-head", &b)?;
        }
    }
    Ok(bytes.clone())
}

fn proof_type(kind: &str) -> R<(&'static str, usize, &'static str)> {
    match kind {
        "auth" => Ok(("seallink-auth-entry/1", 16, "AUTH_KEY_UNPINNED")),
        "devices" => Ok(("seallink-device-entry/1", 16, "DEVICE_UNAUTHORIZED")),
        "members" => Ok(("seallink-member-entry/1", 34, "MANIFEST_MISMATCH")),
        "certs" => Ok(("seallink-cert-entry/1", 20, "MANIFEST_MISMATCH")),
        _ => Err("WIRE_MEMBER"),
    }
}

pub fn set(i: &Value, kind: &str, bundle: &Value, res: &Resolved, manifest: &Value) -> R<()> {
    membership(i, kind, bundle, res, manifest)?;
    if kind != "certs" {
        check_seal(i, &bundle["entry"]["seal"], &mut i["journal"].clone())?;
    }
    Ok(())
}

pub(super) fn membership(
    i: &Value,
    kind: &str,
    bundle: &Value,
    res: &Resolved,
    manifest: &Value,
) -> R<()> {
    let (typ, depth, code) = proof_type(kind)?;
    let p = &bundle["proof"];
    let head = &bundle["head"];
    let entry = &bundle["entry"];
    let pin = &manifest["sets"][kind];
    if bundle.is_null() {
        return Err(code);
    }
    if !bundle.as_object().is_some_and(|o| {
        o.len() == 3
            && ["head", "entry", "proof"]
                .iter()
                .all(|k| o.contains_key(*k))
    }) {
        return Err("WIRE_MEMBER");
    }
    if !crate::schema::valid_def("common.schema.json", "SetEntryMerkleProof", p) {
        return Err("WIRE_MEMBER");
    }
    wire::validate(head, Some("seallink-set-head/1"), i)?;
    wire::validate(entry, Some(typ), i)?;
    if head["owner"] != res.name
        || head["network"] != manifest["network"]
        || head["seq"] != pin["seq"]
        || pin["sha256"] != hash(head)
    {
        return Err(if kind == "devices" {
            "MANIFEST_MISMATCH"
        } else {
            code
        });
    }
    if kind == "devices" && entry["owner"] != res.name {
        return Err("MANIFEST_MISMATCH");
    }
    if head["set_kind"] != kind
        || entry["owner"] != res.name
        || entry["network"] != manifest["network"]
        || arr(&p["steps"]).len() != depth
    {
        return Err(code);
    }
    let leaf = wire::tagged(typ, &wire::jcs(entry));
    if p["leaf_digest"] != wire::hex(&leaf) {
        return Err(code);
    }
    let mut cur = wire::tagged("seallink-merkle-leaf/1", &leaf);
    for step in arr(&p["steps"]) {
        let h = wire::unhex(strv(&step["hash"]))
            .filter(|x| x.len() == 32)
            .ok_or(code)?;
        let mut block = [0u8; 64];
        let (a, b) = block.split_at_mut(32);
        match step["side"].as_str() {
            Some("L") => {
                a.copy_from_slice(&h);
                b.copy_from_slice(&cur);
            }
            Some("R") => {
                a.copy_from_slice(&cur);
                b.copy_from_slice(&h);
            }
            _ => return Err(code),
        }
        cur = wire::tagged("seallink-merkle-node/1", &block);
    }
    if wire::hex(&cur) != strv(&head["merkle_root"]) || p["root"] != head["merkle_root"] {
        return Err(code);
    }
    if matches!(kind, "auth" | "devices") && entry["alg"].as_str().unwrap_or("bip340") == "bip340" {
        disjoint(
            &res.value,
            &res.update["owner_policy"],
            &manifest["role_policies"],
            Some(&entry["key"]),
        )?;
    }
    Ok(())
}
pub(super) fn check_seal(i: &Value, seal: &Value, journal: &mut Value) -> R<()> {
    let chain = &i["chain"];
    let key = format!("seal:{}", reg_key(seal));
    if !journal.is_null() {
        let state = crate::grants::Journal::from_seed(
            journal,
            strv(&chain["network"]),
            strv(&chain["genesis"]),
        )?
        .state;
        if !state["closures"][&key].is_null() {
            return Err("SEAL_SPENT");
        }
    }
    let depth = num(&i["required_depth"])
        .max(num(&i["operator_min_depth"]))
        .max(1);
    let result = ledger::seal(chain, seal, depth);
    if result == Err("SEAL_SPENT") && !journal.is_null() {
        append(
            i,
            journal,
            "closure",
            &json!({"cause":"SEAL_SPENT","observed_at":chain["now"],"subject":{"subject_kind":"seal","outpoint":outpoint(seal)}}),
        )?;
    }
    result
}
pub(super) fn entrypoint(name: &str, i: &Value) -> R<()> {
    let (kind, owner, doc, proof) = match name {
        "set_entry" => (
            strv(&i["set_kind"]),
            strv(&i["owner_name"]),
            &i["owner_manifest"],
            &i["entry_proof"],
        ),
        "member_entry_proof" => (
            "members",
            strv(&i["operator_name"]),
            &i["operator_manifest"],
            &i["member_proof"],
        ),
        _ => {
            wire::validate(&i["statement"], Some("seallink-statement/1"), i)?;
            (
                "certs",
                strv(&i["statement"]["payload"]["issuer"]["name"]),
                &i["owner_manifest"],
                &i["cert_proof"],
            )
        }
    };
    proof_type(kind)?;
    let r = resolve(
        i,
        owner,
        &i["expected_registration"],
        &i["expected_owner_policy"],
        None,
    )?;
    gate(i, &r, false)?;
    let mut journal = i["journal"].clone();
    let m = manifest(i, &r, doc, &mut journal)?;
    membership(i, kind, proof, &r, &m)?;
    if name == "member_entry_proof" {
        let e = &proof["entry"];
        let p = &i["member_pin"];
        if p["name"] != e["name"]
            || p["registration"] != e["registration"]
            || spk(&p["owner_policy"])? != spk(&e["owner_policy"])?
        {
            return Err("MANIFEST_MISMATCH");
        }
    }
    if kind != "certs" {
        check_seal(i, &proof["entry"]["seal"], &mut journal)?;
    }
    if name == "cert_entry_proof" {
        let e = &proof["entry"];
        let env = &i["statement"];
        let p = &env["payload"];
        if e["statement_id"] != hash(p)
            || e["statement_content_addr"] != hash(env)
            || e["seq"] != p["seq"]
            || e["statement_kind"] != p["statement_kind"]
        {
            return Err("MANIFEST_MISMATCH");
        }
        super::authority::entrypoint("statement", i)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn orphaned_removal_survives_successor_and_replay() {
        let old = json!({"seq":17,"removed_sets":{"members":5,"auth":2},"sets":{}});
        let mut candidate = json!({"seq":3,"sets":{"auth":{"seq":2,"sha256":"new"}}});
        assert_eq!(
            check_head(&old, &mut candidate, false),
            Err("MANIFEST_ROLLBACK")
        );
        candidate["sets"]["auth"]["seq"] = json!(3);
        check_head(&old, &mut candidate, false).unwrap();
        assert_eq!(candidate["removed_sets"], old["removed_sets"]);
        let mut second = json!({"seq":4,"sets":{"members":{"seq":4}}});
        assert_eq!(
            check_head(&candidate, &mut second, false),
            Err("MANIFEST_ROLLBACK")
        );
    }
    #[test]
    fn confirmed_manifest_reorg_replays_all_prior_removals() {
        let owner = "id/test";
        let tx = "ab".repeat(32);
        let blk = "cd".repeat(32);
        let genesis = "ef".repeat(32);
        let key = json!({"kind":"key","pk":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"});
        let pin = json!({"txid":tx,"vout":0});
        let m = json!({"type":"seallink-manifest/1","network":"main","owner":owner,"seq":2,"sets":{"auth":{"seq":5,"sha256":"22".repeat(32)}}});
        let value = wire::jcs(&json!({"m":{"h":hash(&m),"s":2}}));
        let mut bytes = vec![0x52, owner.len() as u8];
        bytes.extend(owner.bytes());
        bytes.extend([1, 0xfe, 0x4c, value.len() as u8]);
        bytes.extend(value);
        bytes.extend([0x6d, 0x6d]);
        bytes.extend(spk(&key).unwrap());
        let u = json!({"op":"NAME_FIRSTUPDATE","txid":tx,"vout":0,"owner_policy":key,"confirmed_height":1,"block_hash":blk,
            "firstupdate_self_funded":true,"output_script_hex":wire::hex(&bytes)});
        let i = json!({"chain":{"network":"main","genesis":genesis,"tip_height":2,"txs":{},"blocks":{blk:1},
            "names":{owner:{"registration":pin,"updates":[u]}}}});
        let r = resolve(&i, owner, &pin, &key, None).unwrap();
        let mut journal = json!({"journal_id":"aa".repeat(32),"manifest_heads":[{"name":owner,"reg_key":reg_key(&pin),"seq":20,
            "sha256":"33".repeat(32),"anchoring_txid":"bb".repeat(32),"sets":{},"removed_sets":{"members":18,"auth":4}}]});
        let mut blocked = journal.clone();
        blocked["manifest_heads"][0]["removed_sets"]["auth"] = json!(5);
        assert_eq!(manifest(&i, &r, &m, &mut blocked), Err("MANIFEST_ROLLBACK"));
        assert!(blocked.get("initial_entries").is_none());
        manifest(&i, &r, &m, &mut journal).unwrap();
        assert_eq!(journal["initial_entries"].as_array().unwrap().len(), 1);
        let reconstructed = crate::grants::Journal::from_seed(&journal, "main", &genesis)
            .unwrap()
            .restarted()
            .unwrap();
        assert_eq!(
            reconstructed.state["manifest_heads"][0]["removed_sets"],
            json!({"members":18,"auth":4})
        );
        manifest(&i, &r, &m, &mut journal).unwrap();
        assert_eq!(journal["initial_entries"].as_array().unwrap().len(), 1);
    }
}
