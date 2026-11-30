//! Refusal / edge-case behaviour of the sl-merkle verifiers (derived from the spec rules).

mod common;

use common::j;
use sl_core::Value;
use sl_merkle::batch::{batch_root, verify_batch_proof, BatchTree, MAX_BATCH_PROOF_STEPS};
use sl_merkle::log::{
    batch_empty_root, checkpoint_state_id, log_batch_root, log_entry_digest, LogEntryKind,
};
use sl_merkle::rfc9162::{
    append_rfc9162_leaf, bag_peaks, checkpoint_leaf, empty_root, inclusion_path, mth, peaks,
    root_from_inclusion_path, verify_peaks,
};
use sl_merkle::smt::{
    denial_key, parse_denial_key, smt_default, smt_key, DenialKind, Smt, SmtProof, SmtState,
};
use sl_merkle::sparse_set::{set_mask, verify_set_entry_proof, SetKind, SparseSet};
use sl_merkle::{tagged_hash, MerkleError, MerkleProof, ProofStep, Side};

fn d(i: u8) -> [u8; 32] {
    let mut x = [0u8; 32];
    x[0] = i;
    x[31] = i.wrapping_mul(7);
    x
}

#[test]
fn batch_size_bounds_and_step_limit() {
    assert_eq!(batch_root(&[]), Err(MerkleError::BadBatchSize(0)));
    // N == 1: root = L_0.
    let one = BatchTree::build(&[d(1)]).unwrap();
    assert_eq!(one.root(), tagged_hash("seallink-merkle-leaf/1", &d(1)));
    assert!(one.proof(0).unwrap().steps.is_empty());
    // More than 16 steps refuses even if the fold is consistent.
    let mut p = one.proof(0).unwrap();
    for _ in 0..=MAX_BATCH_PROOF_STEPS {
        p.steps.push(ProofStep {
            side: Side::R,
            hash: d(9),
        });
    }
    p.root = p.computed_root();
    assert!(matches!(
        verify_batch_proof(&p, &p.root.clone()),
        Err(MerkleError::TooManySteps { .. })
    ));
    // Every proof of a 7-leaf tree verifies; a proof against another root does not.
    let items: Vec<_> = (1..=7).map(d).collect();
    let t = BatchTree::build(&items).unwrap();
    for i in 0..7 {
        let p = t.proof(i).unwrap();
        assert!(verify_batch_proof(&p, &t.root()).is_ok());
        assert_eq!(
            verify_batch_proof(&p, &d(0)),
            Err(MerkleError::RootMismatch)
        );
    }
    // Swapping a side breaks the fold.
    let mut p = t.proof(2).unwrap();
    p.steps[0].side = if p.steps[0].side == Side::L {
        Side::R
    } else {
        Side::L
    };
    assert_eq!(
        verify_batch_proof(&p, &t.root()),
        Err(MerkleError::ProofRootMismatch)
    );
}

#[test]
fn merkle_proof_json_is_closed() {
    let mk = |root: &str, extra: &str, side: &str| {
        j(&format!(
            r#"{{"root":"{root}","leaf_digest":"{}","steps":[{{"side":"{side}","hash":"{}"}}]{extra}}}"#,
            "11".repeat(32),
            "22".repeat(32)
        ))
    };
    let z = "00".repeat(32);
    let ok = mk(&z, "", "L");
    let p = MerkleProof::from_json(&ok).unwrap();
    assert_eq!(p.to_json(), ok);
    assert!(MerkleProof::from_json(&mk(&z, r#","x":1"#, "L")).is_err());
    assert!(MerkleProof::from_json(&mk(&"AA".repeat(32), "", "L")).is_err());
    assert!(MerkleProof::from_json(&mk(&z, "", "l")).is_err());
}

#[test]
fn sparse_set_rules() {
    assert!(SparseSet::new(0, d(1)).is_err());
    assert!(SparseSet::new(65, d(1)).is_err());
    let seed = d(42);
    let mut s = SparseSet::for_kind(SetKind::Auth, seed);
    assert_eq!(s.root(), set_mask(&seed, 16, 0));
    let s1 = s.insert(d(1)).unwrap();
    assert!(matches!(s.insert(d(1)), Err(MerkleError::SlotOccupied(_))));
    assert!(matches!(
        s.insert_at(s1, d(2)),
        Err(MerkleError::SlotOccupied(_))
    ));
    assert_eq!(
        s.insert_at(1 << 16, d(3)),
        Err(MerkleError::IndexOutOfRange)
    );
    for i in 2..40 {
        s.insert(d(i)).unwrap();
    }
    let root = s.root();
    for (slot, ld) in s.entries().map(|(a, b)| (a, *b)).collect::<Vec<_>>() {
        let p = s.proof(slot).unwrap();
        assert_eq!(p.steps.len(), 16);
        assert!(verify_set_entry_proof(&p, 16, &ld, &root).is_ok());
        assert_eq!(
            verify_set_entry_proof(&p, 16, &d(200), &root),
            Err(MerkleError::LeafMismatch)
        );
        assert!(matches!(
            verify_set_entry_proof(&p, 34, &ld, &root),
            Err(MerkleError::WrongStepCount { .. })
        ));
    }
    // Members depth 34 handles slots above 2^32.
    let mut m = SparseSet::for_kind(SetKind::Members, seed);
    m.insert_at((1u64 << 33) + 5, d(7)).unwrap();
    let p = m.proof((1u64 << 33) + 5).unwrap();
    assert!(verify_set_entry_proof(&p, 34, &d(7), &m.root()).is_ok());
}

#[test]
fn rfc9162_properties() {
    let leaves: Vec<_> = (1..=13u8)
        .map(|i| checkpoint_leaf(i as u64, &d(i)))
        .collect();
    assert_eq!(mth(&[]), empty_root());
    assert_eq!(bag_peaks(&[]), empty_root());
    for n in 0..leaves.len() {
        let pk = peaks(&leaves[..n]);
        assert_eq!(pk.len(), (n as u64).count_ones() as usize);
        assert!(verify_peaks(&pk, n as u64, &mth(&leaves[..n])).is_ok());
        assert_eq!(
            append_rfc9162_leaf(&pk, n as u64, &leaves[n]).unwrap(),
            mth(&leaves[..=n])
        );
        for m in 0..n {
            let path = inclusion_path(&leaves[..n], m).unwrap();
            assert_eq!(
                root_from_inclusion_path(m as u64, n as u64, &leaves[m], &path).unwrap(),
                mth(&leaves[..n])
            );
        }
    }
    let pk = peaks(&leaves[..5]);
    assert!(matches!(
        append_rfc9162_leaf(&pk[..1], 5, &leaves[5]),
        Err(MerkleError::BadPeaks { .. })
    ));
    assert!(root_from_inclusion_path(5, 5, &leaves[0], &[]).is_err());
    let mut long = inclusion_path(&leaves[..5], 1).unwrap();
    long.push(d(1));
    assert_eq!(
        root_from_inclusion_path(1, 5, &leaves[1], &long),
        Err(MerkleError::BadPathLength)
    );
}

#[test]
fn smt_canonical_rules() {
    let mut t = Smt::new();
    let k1 = denial_key(DenialKind::Act, &d(1));
    let k2 = denial_key(DenialKind::Target, &d(2));
    t.insert_str(&k1, d(10));
    t.insert_str(&k2, d(11));
    let root = t.root();
    let p = t.prove_str(&k1);
    assert_eq!(p.state, SmtState::Included(d(10)));
    assert!(p.verify_against(&root).is_ok());
    // Wrong value / wrong root.
    let mut bad = p.clone();
    bad.state = SmtState::Included(d(12));
    assert_eq!(bad.verify(), Err(MerkleError::ProofRootMismatch));
    assert_eq!(p.verify_against(&d(0)), Err(MerkleError::RootMismatch));
    // Bitmap / siblings count mismatch.
    let mut bad = p.clone();
    bad.siblings.push(d(3));
    assert!(matches!(
        bad.verify(),
        Err(MerkleError::BitmapMismatch { .. })
    ));
    // Non-canonical: a 1-bit whose sibling equals the default D[h-1].
    let mut bad = p.clone();
    bad.bitmap[31] |= 1; // d = 255 -> h = 1 -> default D[0]
    bad.siblings.insert(0, smt_default(0));
    assert_eq!(
        bad.verify(),
        Err(MerkleError::NonCanonicalSibling { height: 1 })
    );
    // Absence proof for an absent key; included-claim for it fails.
    let k3 = denial_key(DenialKind::Rel, &d(3));
    let a = t.prove_str(&k3);
    assert_eq!(a.state, SmtState::Absent);
    assert!(a.verify_against(&root).is_ok());
    let mut lie = a.clone();
    lie.state = SmtState::Included(d(1));
    assert!(lie.verify().is_err());
    // JSON: value iff included.
    assert_eq!(SmtProof::from_json(&p.to_json()).unwrap(), p);
    let mut jv = p.to_json();
    jv.as_object_mut().unwrap().remove("value");
    assert_eq!(SmtProof::from_json(&jv), Err(MerkleError::BadState));
    let mut jv = a.to_json();
    jv.as_object_mut()
        .unwrap()
        .insert("value", Value::from("00".repeat(32)));
    assert_eq!(SmtProof::from_json(&jv), Err(MerkleError::BadState));
    // Removing a key restores the previous root.
    t.remove(&smt_key(&k2));
    let mut only = Smt::new();
    only.insert_str(&k1, d(10));
    assert_eq!(t.root(), only.root());
}

#[test]
fn denial_key_strings() {
    let id = d(5);
    let s = denial_key(DenialKind::Cred, &id);
    assert_eq!(parse_denial_key(&s), Some((DenialKind::Cred, id)));
    assert_eq!(parse_denial_key(&s.replace("|*", "")), None);
    assert_eq!(parse_denial_key(&s.replace("cred:", "foo:")), None);
    assert_eq!(parse_denial_key(&s.to_uppercase()), None);
}

#[test]
fn log_batch_and_state_id() {
    assert_eq!(log_batch_root(&[]).unwrap(), batch_empty_root());
    let e = log_entry_digest(LogEntryKind::Issue, &d(1));
    assert_eq!(
        log_batch_root(&[e]).unwrap(),
        tagged_hash("seallink-merkle-leaf/1", &e)
    );
    let cp = |seq: u64, vout: u64| {
        j(&format!(
            r#"{{"type":"seallink-log-checkpoint/1","seq":{seq},"prev_log_outpoint":{{"txid":"{}","vout":{vout}}}}}"#,
            "00".repeat(32)
        ))
    };
    assert_eq!(
        checkpoint_state_id(&cp(2, 1)).unwrap(),
        checkpoint_state_id(&cp(2, 3)).unwrap()
    );
    assert_ne!(
        checkpoint_state_id(&cp(2, 1)).unwrap(),
        checkpoint_state_id(&cp(3, 1)).unwrap()
    );
    let mut no_prev = cp(2, 1);
    no_prev.as_object_mut().unwrap().remove("prev_log_outpoint");
    assert_eq!(
        checkpoint_state_id(&cp(2, 1)).unwrap(),
        sl_core::sha256(&no_prev.to_jcs())
    );
}
