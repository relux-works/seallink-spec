//! Direct-suite vector coverage for every Merkle / log / journal / fs-verity / artifact-id section
//! of `vectors/wire-jcs-and-hashes.json` and `merkle_batch_0x02` of
//! `vectors/ledger-scripts-and-opreturn.json`. Run with `--nocapture` to see per-section counts.

mod common;

use common::{h, load_vectors, Tally};
use sl_core::Value;
use sl_merkle::artifact::artifact_target_id_of;
use sl_merkle::batch::{sort_dedup, verify_batch_inclusion, verify_batch_proof, BatchTree};
use sl_merkle::fsverity::{fsverity_digest, is_canonical_fsverity_params};
use sl_merkle::journal::{journal_c0, journal_next, JournalChain};
use sl_merkle::log::{log_entry_digest, LogEntryKind, LogIdParams, LogPredecessor, Outpoint};
use sl_merkle::rfc9162::{
    append_rfc9162_leaf, checkpoint_leaves, empty_root, inclusion_path, mth, peaks,
    verify_inclusion, verify_peaks, CheckpointsInclusionProof,
};
use sl_merkle::smt::{smt_default, smt_empty_root, Smt, SmtProof};
use sl_merkle::sparse_set::{
    set_leaf_digest, slot_from_steps, verify_set_entry, verify_set_entry_proof, SetKind, SparseSet,
};
use sl_merkle::MerkleProof;

fn wire() -> Value {
    load_vectors("wire-jcs-and-hashes.json")
}

fn prims() -> Value {
    wire()["artifact_and_log_primitives"].clone()
}

#[test]
fn salted_set_merkle_construction() {
    let mut t = Tally::new("salted_set_merkle_construction");
    for v in prims()["salted_set_merkle_construction"]
        .as_array()
        .unwrap()
    {
        let id = v["id"].as_str().unwrap().to_string();
        let depth = v["depth"].as_u64().unwrap() as u32;
        let root = h(&v["root"]);
        let mut set = SparseSet::new(depth, h(&v["mask_seed_hex"])).unwrap();
        let mut ok = true;
        let mut digests = vec![];
        for e in v["entries"].as_array().unwrap() {
            let ld = set_leaf_digest(e).unwrap();
            let slot = set.insert(ld).unwrap();
            if let Some(si) = v.get("slot_index") {
                ok &= slot == si.as_u64().unwrap();
            }
            digests.push((ld, slot, e.clone()));
        }
        ok &= set.root() == root;
        let proofs = v["proofs"].as_array().unwrap();
        ok &= proofs.len() == digests.len();
        for (pv, (ld, slot, entry)) in proofs.iter().zip(&digests) {
            let p = MerkleProof::from_json(pv).unwrap();
            ok &= p.leaf_digest == *ld && p.root == root;
            ok &= verify_set_entry_proof(&p, depth, ld, &root).is_ok();
            let kind = SetKind::from_entry_type(entry["type"].as_str().unwrap()).unwrap();
            ok &= kind.depth() == depth;
            ok &= verify_set_entry(kind, entry, &p, &root).is_ok();
            ok &= slot_from_steps(&p.steps) == *slot;
            // Builder reproduces the published proof byte-for-byte.
            ok &= set.proof(*slot).unwrap().to_json() == *pv;
            // Wrong depth / wrong root / tampered step are refused.
            ok &= verify_set_entry_proof(&p, depth + 1, ld, &root).is_err();
            let mut bad = p.clone();
            bad.steps[depth as usize / 2].hash[0] ^= 1;
            ok &= verify_set_entry_proof(&bad, depth, ld, &root).is_err();
        }
        t.check(id, ok);
    }
    t.finish();
}

#[test]
fn rfc9162_checkpoints_tree() {
    let mut t = Tally::new("rfc9162_checkpoints_tree");
    let r = &prims()["rfc9162_checkpoints_tree"];
    let ids: Vec<[u8; 32]> = r["checkpoint_content_addrs"]
        .as_array()
        .unwrap()
        .iter()
        .map(h)
        .collect();
    let c = checkpoint_leaves(&ids);
    t.check(
        "empty_root",
        empty_root() == h(&r["empty_root"]) && mth(&[]) == h(&r["empty_root"]),
    );
    for n in [3usize, 4, 5] {
        t.check(
            format!("mth_{n}"),
            mth(&c[..n]) == h(&r[format!("mth_{n}").as_str()]),
        );
    }
    let p3: Vec<[u8; 32]> = r["peaks_3"].as_array().unwrap().iter().map(h).collect();
    t.check(
        "peaks_3",
        peaks(&c[..3]) == p3
            && verify_peaks(&p3, 3, &h(&r["mth_3"])).is_ok()
            && append_rfc9162_leaf(&p3, 3, &c[3]).unwrap() == h(&r["mth_4"])
            && append_rfc9162_leaf(&peaks(&c[..4]), 4, &c[4]).unwrap() == h(&r["mth_5"])
            && append_rfc9162_leaf(&[], 0, &c[0]).unwrap() == c[0],
    );
    let ip = CheckpointsInclusionProof::from_json(&r["inclusion_idx2_in_5"]).unwrap();
    let mth5 = h(&r["mth_5"]);
    let li = ip.leaf_index as usize;
    t.check(
        "inclusion_idx2_in_5",
        ip.verify(&c[li], &mth5).is_ok()
            && inclusion_path(&c[..ip.tree_size as usize], li).unwrap() == ip.hashes
            && ip.verify(&c[li + 1], &mth5).is_err()
            // Path length must match (leaf_index, tree_size); index must be < tree_size.
            && verify_inclusion(ip.leaf_index, 9, &c[li], &ip.hashes, &mth5).is_err()
            && verify_inclusion(ip.leaf_index, 2, &c[li], &ip.hashes, &mth5).is_err()
            && verify_inclusion(ip.leaf_index, ip.tree_size, &c[li], &ip.hashes[..2], &mth5).is_err(),
    );
    t.finish();
}

fn smt_from_kv(kv: &Value) -> Smt {
    let mut s = Smt::new();
    for (k, v) in kv.as_object().unwrap() {
        s.insert_str(k, h(v));
    }
    s
}

#[test]
fn smt256_fixed_depth() {
    let mut t = Tally::new("smt256_fixed_depth");
    let s = &prims()["smt256_fixed_depth"];
    t.check("D0", smt_default(0) == h(&s["D0"]));
    t.check("D1", smt_default(1) == h(&s["D1"]));
    t.check(
        "D256_empty_root",
        smt_empty_root() == h(&s["D256_empty_root"]) && Smt::new().root() == smt_empty_root(),
    );
    let tree = smt_from_kv(&s["kv"]);
    t.check("root", tree.root() == h(&s["root"]));
    for name in ["inclusion_proof", "absence_proof"] {
        let pv = &s[name];
        let p = SmtProof::from_json(pv).unwrap();
        let ok =
            p.verify_against(&h(&s["root"])).is_ok() && tree.prove_str(&p.key_str).to_json() == *pv;
        t.check(name, ok);
    }
    t.finish();
}

#[test]
fn smt256_multi_leaf() {
    let mut t = Tally::new("smt256_multi_leaf");
    let s = &prims()["smt256_multi_leaf"];
    let tree = smt_from_kv(&s["kv"]);
    let root = h(&s["root"]);
    t.check("root", tree.root() == root);
    for (i, pv) in s["proofs"].as_array().unwrap().iter().enumerate() {
        let p = SmtProof::from_json(pv).unwrap();
        let ok = p.verify_against(&root).is_ok() && tree.prove_str(&p.key_str).to_json() == *pv;
        t.check(format!("proofs[{i}]"), ok);
    }
    t.finish();
}

#[test]
fn log_entry_digests() {
    let mut t = Tally::new("log_entry_digests");
    let l = &prims()["log_entry_digests"];
    let ca = h(&l["input_content_addr"]);
    for (b, key) in [(1u8, "entry_0x01"), (2, "entry_0x02"), (3, "entry_0x03")] {
        let kind = LogEntryKind::from_byte(b).unwrap();
        t.check(key, log_entry_digest(kind, &ca) == h(&l[key]));
    }
    t.finish();
}

fn outpoint(v: &Value) -> Outpoint {
    Outpoint {
        txid: h(&v["txid"]),
        vout: v["vout"].as_u64().unwrap(),
    }
}

fn log_id_params(g: &Value) -> LogIdParams {
    LogIdParams {
        genesis: h(&g["genesis"]),
        genesis_seal_outpoint: outpoint(&g["genesis_seal_outpoint"]),
        issuer_name: g["name"].as_str().unwrap().into(),
        issuer_registration: outpoint(&g["registration"]),
        network: g["network"].as_str().unwrap().into(),
        role: g["role"].as_str().unwrap().into(),
        predecessor: g.get("predecessor_log_id").map(|p| LogPredecessor {
            log_id: h(p),
            terminal_denials_root: h(&g["predecessor_terminal_denials_root"]),
        }),
    }
}

#[test]
fn log_id_vectors() {
    let mut t = Tally::new("log_id_golden + log_id_with_predecessor");
    for key in ["log_id_golden", "log_id_with_predecessor"] {
        let g = &prims()[key];
        t.check(key, log_id_params(g).log_id() == h(&g["log_id"]));
    }
    t.finish();
}

#[test]
fn artifact_target_ids() {
    let mut t = Tally::new("artifact_target_ids");
    for v in prims()["artifact_target_ids"].as_array().unwrap() {
        let ai = &v["artifact_identity"];
        let mut ok = artifact_target_id_of(ai).unwrap() == h(&v["target_id"]);
        if ai["scheme"].as_str() == Some("fsverity-sha256") {
            ok &= is_canonical_fsverity_params(&ai["params"]);
        }
        // params never influence target_id.
        let mut stripped = ai.clone();
        stripped.as_object_mut().unwrap().remove("params");
        ok &= artifact_target_id_of(&stripped).unwrap() == h(&v["target_id"]);
        t.check(v["id"].as_str().unwrap(), ok);
    }
    t.finish();
}

/// Parse a byte-pattern description `"<count>*0x<byte> || <count>*0x<byte> ..."`.
fn parse_pattern(p: &str) -> Vec<u8> {
    let mut out = vec![];
    for part in p.split("||") {
        let (n, b) = part.trim().split_once('*').expect("count*byte");
        let n: usize = n.trim().parse().unwrap();
        let b = u8::from_str_radix(b.trim().trim_start_matches("0x"), 16).unwrap();
        out.extend(std::iter::repeat_n(b, n));
    }
    out
}

#[test]
fn fsverity_sha256_linux() {
    let mut t = Tally::new("fsverity_sha256_linux");
    for v in prims()["fsverity_sha256_linux"].as_array().unwrap() {
        let data = if let Some(x) = v.get("data_hex") {
            sl_core::from_hex_lower(x.as_str().unwrap()).unwrap()
        } else if let Some(dp) = v.get("data_pattern") {
            vec![dp["byte"].as_u64().unwrap() as u8; dp["length"].as_u64().unwrap() as usize]
        } else {
            parse_pattern(v["pattern"].as_str().unwrap())
        };
        let ok = data.len() as u64 == v["data_len"].as_u64().unwrap()
            && fsverity_digest(&data) == h(&v["digest"]);
        t.check(v["id"].as_str().unwrap(), ok);
    }
    t.finish();
}

#[test]
fn journal_commit_vectors() {
    let mut t = Tally::new("journal_commit_vectors");
    let j = &wire()["journal_commit_vectors"];
    let jid = h(&j["journal_id"]);
    t.check("c0", journal_c0(&jid) == h(&j["c0"]));
    let mut chain = JournalChain::new(jid);
    let mut prev = journal_c0(&jid);
    for st in j["steps"].as_array().unwrap() {
        let c = journal_next(&prev, &st["entry"]);
        let c2 = chain.append(&st["entry"]);
        let ok =
            c == h(&st["c_after"]) && c2 == c && chain.pos == st["entry"]["pos"].as_u64().unwrap();
        t.check(st["id"].as_str().unwrap(), ok);
        prev = c;
    }
    t.finish();
}

#[test]
fn merkle_batch_0x02() {
    let mut t = Tally::new("merkle_batch_0x02");
    let mb = load_vectors("ledger-scripts-and-opreturn.json")["merkle_batch_0x02"].clone();
    let unsorted: Vec<[u8; 32]> = mb["unsorted_input_digests"]
        .as_array()
        .unwrap()
        .iter()
        .map(h)
        .collect();
    let sorted: Vec<[u8; 32]> = mb["sorted_digests"]
        .as_array()
        .unwrap()
        .iter()
        .map(h)
        .collect();
    t.check("sorted_digests", sort_dedup(&unsorted) == sorted);
    // Duplicates are removed before building.
    let mut dup = unsorted.clone();
    dup.push(unsorted[0]);
    let tree = BatchTree::build(&dup).unwrap();
    let root = h(&mb["merkle_root"]);
    t.check(
        "merkle_root",
        tree.root() == root && tree.digests() == sorted.as_slice(),
    );
    for (i, pv) in mb["proofs"].as_array().unwrap().iter().enumerate() {
        let p = MerkleProof::from_json(pv).unwrap();
        let ok = verify_batch_proof(&p, &root).is_ok()
            && verify_batch_inclusion(&p, &sorted[i], &root).is_ok()
            && tree.proof_for(&p.leaf_digest).unwrap().to_json() == *pv;
        t.check(format!("proofs[{i}]"), ok);
    }
    let neg = MerkleProof::from_json(&mb["negative_tampered_proof"]).unwrap();
    t.check(
        "negative_tampered_proof",
        verify_batch_proof(&neg, &root).is_err(),
    );
    // The OP_RETURN frame carries the root as its 32-byte commitment
    // (6a 05 "SLNK" <action=02> <push 0x22> <version 01> <commitment:32> <loc_type>).
    let op = sl_core::from_hex_lower(mb["opreturn_hex"].as_str().unwrap()).unwrap();
    t.check(
        "opreturn_hex commitment",
        op.len() == 42
            && &op[..7] == b"\x6a\x05SLNK\x02"
            && op[7] == 0x22
            && op[8] == 0x01
            && op[9..41] == root,
    );
    t.finish();
}
