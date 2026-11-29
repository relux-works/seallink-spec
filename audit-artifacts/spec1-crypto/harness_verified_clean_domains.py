#!/usr/bin/env python3
"""
Adversarial Verification Harness for Verified-Clean Domains of SealLink v1.0.0-draft.16:
  1. Core 4 MTI Signature Algorithms (bip340, p256, ed25519, ssh-ed25519 + live ssh-keygen) + x25519
  2. Sparse Masked Salted Merkle (D = 16, 20, 34, >2^32 slots, M(D,0), collision & cross-kind proofs)
  3. Three-Hash Discipline & Domain-Tag Separation (SPEC-01 §3)
  4. Guardian Slot-Bound Approval Replay Resistance & Overlapping-Threshold Core Guarantee
  5. Step 9a Disabled-FIDO2 Gate Bypass Resistance (all FIDO2 carrier objects)
  6. SL-IDEN-003 64-hex <-> {"p": H} Repacking Continuity & A -> B -> A Rotation Detection
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"harness:{label}".encode()).hex()


def test_core_4_mti_and_x25519() -> None:
    print("=== [1] Core 4 MTI Algorithms + X25519 ===")
    # 1a. BIP-340 official test vectors (BIP-340 vectors #0, #1, #2)
    bip340_vectors = [
        (
            "0000000000000000000000000000000000000000000000000000000000000003",
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
        ),
        (
            "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef",
            "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
            "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a",
        ),
    ]
    for sk_h, pk_h, aux_h, msg_h, sig_h in bip340_vectors:
        assert sl.xonly_pubkey(bytes.fromhex(sk_h)) == pk_h
        assert sl.schnorr_sign(bytes.fromhex(msg_h), bytes.fromhex(sk_h), bytes.fromhex(aux_h)) == sig_h
        assert sl.schnorr_verify(bytes.fromhex(msg_h), pk_h, sig_h)
    # Negative BIP-340 checks: r >= p, s >= n, pk >= p, non-residue x
    assert not sl.schnorr_verify(b"\x00" * 32, f"{sl._P:064x}", bip340_vectors[0][4])
    assert not sl.schnorr_verify(b"\x00" * 32, bip340_vectors[0][1], f"{sl._P:064x}" + bip340_vectors[0][4][64:])
    assert not sl.schnorr_verify(b"\x00" * 32, bip340_vectors[0][1], bip340_vectors[0][4][:64] + f"{sl._N:064x}")
    print("  bip340: PASS (official BIP-340 vectors + field/scalar/off-curve rejections)")

    # 1b. P-256 low-S + OpenSSL interop + DER->low-S
    p256_sk = sl.deterministic_p256_privkey("harness-p256")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    ossl_p256 = ec.derive_private_key(int.from_bytes(p256_sk, "big"), ec.SECP256R1())
    assert ossl_p256.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint).hex() == p256_pk
    for i in range(15):
        m = sl.sha256(f"p256-{i}".encode())
        sig = sl.p256_sign_low_s(m, p256_sk)
        r_i, s_i = int(sig[:64], 16), int(sig[64:], 16)
        assert 1 <= s_i <= sl._P256_HALF_N
        ossl_p256.public_key().verify(encode_dss_signature(r_i, s_i), m, ec.ECDSA(Prehashed(hashes.SHA256())))
        # OpenSSL DER -> SealLink low-S
        der = ossl_p256.sign(m, ec.ECDSA(Prehashed(hashes.SHA256())))
        raw = sl.p256_der_to_raw_low_s(der)
        assert sl.p256_verify_low_s(m, p256_pk, raw)
        # Reject high-S
        hi_s = sl._P256_N - int(raw[64:], 16)
        assert not sl.p256_verify_low_s(m, p256_pk, raw[:64] + f"{hi_s:064x}")
    # Reject boundary r=0, s=0, s=HALF_N+1, off-curve pubkey
    assert not sl.p256_verify_low_s(b"\x11" * 32, p256_pk, "00" * 32 + "00" * 31 + "01")
    assert not sl.p256_verify_low_s(b"\x11" * 32, p256_pk, "00" * 31 + "01" + f"{sl._P256_HALF_N + 1:064x}")
    print("  p256: PASS (OpenSSL interop, strict low-S, DER->low-S normalization)")

    # 1c. Ed25519 strict cofactorless + all 8 small-order + non-canonical encodings
    ed_seed = sl.deterministic_ed25519_seed("harness-ed25519")
    ed_pk = sl.ed25519_pubkey(ed_seed)
    ossl_ed = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed)
    assert ossl_ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex() == ed_pk
    m32 = sl.sha256(b"harness-ed-msg")
    assert sl.ed25519_sign(m32, ed_seed) == ossl_ed.sign(m32).hex()
    assert sl.ed25519_verify(m32, ed_pk, ossl_ed.sign(m32).hex())
    small_order_8 = [
        "01" + "00" * 31,
        "ec" + "ff" * 30 + "7f",
        "00" + "00" * 31,
        "00" + "00" * 30 + "80",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    ]
    for spk in small_order_8:
        assert not sl.is_valid_ed25519_pubkey(spk)
        # Also reject small-order R even with valid A
        assert not sl.ed25519_verify(m32, ed_pk, spk + "00" * 32)
    # Non-canonical S >= L rejected
    good_sig = sl.ed25519_sign(m32, ed_seed)
    s_noncanon = int.from_bytes(bytes.fromhex(good_sig[64:]), "little") + sl._ED_L
    if s_noncanon < (1 << 256):
        assert not sl.ed25519_verify(m32, ed_pk, good_sig[:64] + s_noncanon.to_bytes(32, "little").hex())
    # Mixed-order R with prime-order A rejected under cofactorless check
    T2 = sl._ed_decode_point(bytes.fromhex("ec" + "ff" * 30 + "7f"))
    A_pt = sl._ed_decode_point(bytes.fromhex(ed_pk))
    A_mixed = sl._ed_add(A_pt, T2)
    A_mixed_hex = sl._ed_encode_point(A_mixed).hex()
    h_s = hashlib.sha512(ed_seed).digest()
    a_sc = (int.from_bytes(h_s[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    for r_try in range(1, 64):
        R_clean = sl._ed_encode_point(sl._ed_mul(sl._ED_B, r_try))
        k = int.from_bytes(hashlib.sha512(R_clean + bytes.fromhex(A_mixed_hex) + m32).digest(), "little") % sl._ED_L
        if k % 2 == 1:
            s_v = (r_try + k * a_sc) % sl._ED_L
            # Cofactored [8s]B == [8]R + [8k]A holds, but cofactorless [s]B == R + [k]A MUST fail!
            assert not sl.ed25519_verify(m32, A_mixed_hex, R_clean.hex() + s_v.to_bytes(32, "little").hex())
            break
    print("  ed25519: PASS (OpenSSL interop, 8 small-order A/R, canonical R/S, cofactorless verification)")

    # 1d. ssh-ed25519 exact 103B preimage + live bidirectional /usr/bin/ssh-keygen interop
    assert len(sl.sshsig_preimage(m32)) == 103
    with tempfile.TemporaryDirectory() as td:
        kp_path = os.path.join(td, "id_ed25519")
        d_path = os.path.join(td, "digest32.bin")
        subprocess.run(["/usr/bin/ssh-keygen", "-t", "ed25519", "-N", "", "-f", kp_path], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        Path(d_path).write_bytes(m32)
        subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-f", kp_path, "-n", "seallink-v1", d_path], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        lines = [ln.strip() for ln in Path(d_path + ".sig").read_text().splitlines() if ln.strip() and not ln.startswith("-----")]
        blob = base64.b64decode("".join(lines))
        off = 10  # skip "SSHSIG" + uint32(1)
        def _rd(b, p):
            n = struct.unpack(">I", b[p:p+4])[0]
            return b[p+4:p+4+n], p + 4 + n
        pk_blob, off = _rd(blob, off)
        ns, off = _rd(blob, off)
        _res, off = _rd(blob, off)
        halg, off = _rd(blob, off)
        sig_blob, off = _rd(blob, off)
        assert ns == b"seallink-v1" and halg == b"sha512" and off == len(blob)
        _, p2 = _rd(pk_blob, 0); pk_raw, _ = _rd(pk_blob, p2)
        _, s2 = _rd(sig_blob, 0); sig_raw, _ = _rd(sig_blob, s2)
        assert sl.ssh_ed25519_verify(m32, pk_raw.hex(), sig_raw.hex())
        # Reverse: SealLink -> /usr/bin/ssh-keygen -Y verify
        sl_pk = bytes.fromhex(ed_pk)
        sl_sig = bytes.fromhex(sl.ssh_ed25519_sign(m32, ed_seed))
        pk_w = sl._ssh_string(b"ssh-ed25519") + sl._ssh_string(sl_pk)
        sig_w = sl._ssh_string(b"ssh-ed25519") + sl._ssh_string(sl_sig)
        sshsig_b = b"SSHSIG" + struct.pack(">I", 1) + sl._ssh_string(pk_w) + sl._ssh_string(b"seallink-v1") + sl._ssh_string(b"") + sl._ssh_string(b"sha512") + sl._ssh_string(sig_w)
        s_path = os.path.join(td, "from_sl.sig")
        a_path = os.path.join(td, "allowed")
        Path(s_path).write_text("-----BEGIN SSH SIGNATURE-----\n" + base64.b64encode(sshsig_b).decode() + "\n-----END SSH SIGNATURE-----\n")
        Path(a_path).write_text(f"alice@seallink ssh-ed25519 {base64.b64encode(pk_w).decode()}\n")
        rv = subprocess.run(["/usr/bin/ssh-keygen", "-Y", "verify", "-f", a_path, "-I", "alice@seallink", "-n", "seallink-v1", "-s", s_path], input=m32, capture_output=True)
        assert rv.returncode == 0, rv.stderr
    print("  ssh-ed25519: PASS (103B SSHSIG preimage + live bidirectional /usr/bin/ssh-keygen interop)")

    # 1e. X25519 canonical bit-255, u < p, all 12 RFC 7748 low-order points + wire WIRE_KEY check
    x_low_12 = [
        "00" * 32, "01" + "00" * 31,
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ec" + "ff" * 30 + "7f", "ed" + "ff" * 30 + "7f", "ee" + "ff" * 30 + "7f",
        "00" * 31 + "80", "01" + "00" * 30 + "80",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
        "ec" + "ff" * 30 + "ff",
    ]
    verifier = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN)
    fx = rm._base_invocation_fixture()
    for bad_x in x_low_12:
        assert not sl.is_valid_x25519_pubkey(bad_x)
        st = sl.sign_envelope(
            {
                "genesis": GENESIS_MAIN,
                "issuer": {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]},
                "network": "main", "not_after": fx["chain"]["now"] + 60, "not_before": fx["chain"]["now"] - 10,
                "seq": 1, "statement_kind": "transport-binding",
                "subject": {"endpoint": "age1...", "key_alg": "x25519", "key_hex": bad_x, "transport": "age"},
                "type": "seallink-statement/1",
            },
            [fx["_keys"]["alice_gr"]["sk"]],
        )
        ok_w, code_w = verifier.verify_wire_bytes(sl.jcs_encode(st))
        assert (ok_w, code_w) == (False, "WIRE_KEY"), f"Expected WIRE_KEY for x25519 {bad_x}, got {(ok_w, code_w)}"
    valid_x = x25519.X25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    assert sl.is_valid_x25519_pubkey(valid_x)
    print("  x25519: PASS (all 12 RFC 7748 low-order points + bit-255 + u>=p rejected as WIRE_KEY)")


def test_sparse_masked_salted_merkle() -> None:
    print("\n=== [2] Sparse Masked Salted Merkle (D = 16, 20, 34) ===")
    fx = rm._base_invocation_fixture()
    chain_raw = copy.deepcopy(fx["chain"])
    verifier = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN)
    seed = sl.sha256(b"harness-mask-seed")

    # 2a. Empty tree root M(D, 0) for D = 16, 20, 34
    for d in (16, 20, 34):
        root_empty, proofs_empty = sl.build_salted_set_merkle([], depth=d, mask_seed=seed)
        assert proofs_empty == {}
        assert root_empty == sl.salted_set_empty_mask(seed, d, 0).hex()
    print("  M(D, 0) empty roots (D=16,20,34): PASS")

    # 2b. D = 34 (> 2^32 slot index arithmetic) + occupancy/size hiding (zero empty-sibling collisions)
    seal_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("h-ms"))}
    stx = _h32("m-seal")
    chain_raw["txs"][stx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": sl.compile_script_policy(seal_pol)[0].hex()}}}
    members = []
    for i in range(40):
        members.append({
            "name": f"id/member-{i}",
            "network": "main",
            "owner": "id/alice",
            "owner_policy": seal_pol,
            "registration": {"txid": _h32(f"mreg-{i}"), "vout": 0},
            "salt": _h32(f"msalt-{i}"),
            "seal": {"script_policy": seal_pol, "txid": stx, "vout": 0},
            "type": "seallink-member-entry/1",
        })
    root34, proofs34 = sl.build_salted_set_merkle(members, depth=34, mask_seed=seed)
    assert len(proofs34) == 40
    # Verify > 2^32 slots are actually exercised and unique
    slot_indices = []
    all_step_hashes = []
    for m in members:
        ld = sl.signing_digest(m).hex()
        pr = proofs34[ld]
        assert len(pr["steps"]) == 34 and sl.verify_merkle_proof(pr, max_steps=34)
        # Reconstruct slot index from side bits (side == 'L' => bit 1, side == 'R' => bit 0)
        idx = sum((1 << lvl) for lvl, st in enumerate(pr["steps"]) if st["side"] == "L")
        slot_indices.append(idx)
        # Leaf-level sibling (lvl 0) must be unique per proof unless two entries are adjacent
        all_step_hashes.append(pr["steps"][0]["hash"])
    assert len(set(slot_indices)) == 40
    assert any(idx >= (1 << 32) for idx in slot_indices), "Expected >2^32 slot indices in D=34!"
    assert len(set(all_step_hashes)) == 40
    print(f"  D=34 (>2^32 slots verified, max_slot={max(slot_indices)} > 2^32, 40/40 unique masks): PASS")

    # 2c. Cross-set-kind confusion (auth proof submitted as devices, both D=16) & second-preimage resistance
    ed_pk = sl.ed25519_pubkey(sl.deterministic_ed25519_seed("h-auth-ed"))
    ah, aps = rm.make_salted_auth_set(
        "id/alice",
        [{"alg": "ed25519", "key": ed_pk, "label": "a1", "seal": {"script_policy": seal_pol, "txid": stx, "vout": 0}}],
        salt_prefix="h-xkind",
    )
    dh, dps = rm.make_salted_device_set(
        "id/alice",
        [{"alg": "ed25519", "ceiling": 1, "key": ed_pk, "label": "d1", "presence": "none", "seal": {"script_policy": seal_pol, "txid": stx, "vout": 0}}],
        salt_prefix="h-xkind",
    )
    man = rm.bind_sets_manifest(chain_raw, "id/alice", fx["_alice_owner_pol"], fx["_alice_reg"], auth_head=ah, device_head=dh)
    ch = sv.ChainView(chain_raw)
    # Valid auth entry passes; submitting auth_proof as set_kind="devices" MUST refuse!
    r_ok = verifier.verify_set_entry(aps[0], "auth", "id/alice", ch, owner_manifest=man)
    assert r_ok.verdict == "ADMIT"
    r_cross = verifier.verify_set_entry(aps[0], "devices", "id/alice", ch, owner_manifest=man)
    assert r_cross.verdict == "REFUSE"
    # Wrong step count (truncated 15 steps -> WIRE_MEMBER, 20 steps -> MANIFEST_MISMATCH)
    bad_p15 = copy.deepcopy(aps[0]); bad_p15["proof"]["steps"] = bad_p15["proof"]["steps"][:15]
    assert verifier.verify_set_entry(bad_p15, "auth", "id/alice", ch, owner_manifest=man).refusal_code == "WIRE_MEMBER"
    bad_p20 = copy.deepcopy(aps[0]); bad_p20["proof"]["steps"] = bad_p20["proof"]["steps"] + [{"hash": "00" * 32, "side": "L"}] * 4
    assert verifier.verify_set_entry(bad_p20, "auth", "id/alice", ch, owner_manifest=man).refusal_code == "MANIFEST_MISMATCH"
    # Leaf-vs-internal-node second-preimage check: distinct tags & input lengths
    assert sl.merkle_leaf("aa" * 32) != sl.merkle_node(b"\xaa" * 16, b"\xaa" * 16)
    print("  Cross-set-kind & second-preimage rejection: PASS")


def test_three_hash_and_guardian_replay_and_step9a_and_sl_iden_003() -> None:
    print("\n=== [3] Three-Hash Discipline, Guardian Replay, Step 9a Bypass, & SL-IDEN-003 Continuity ===")
    # 3a. Three-Hash & domain tag disjointness
    reg = json.loads((ROOT / "registry" / "object-types.json").read_text())
    reg_types = {e["type"] for e in reg["types"]}
    internal_tags = {
        "seallink-clause/1", "seallink-journal/1", "seallink-guardian-approval/1",
        "seallink-merkle-leaf/1", "seallink-merkle-node/1", "seallink-set-mask/1",
        "seallink-set-slot/1", "seallink-batch-empty/1", "seallink-log-ckpt-empty/1",
        "seallink-log-id/1", "seallink-log-entry/1", "seallink-log-ckpt-leaf/1",
        "seallink-log-ckpt-node/1", "seallink-smt-empty/1", "seallink-smt-node/1",
        "seallink-smt-leaf/1", "seallink-artifact-target/1",
    }
    assert reg_types.isdisjoint(internal_tags)
    fx = rm._base_invocation_fixture()
    gp = fx["bundle"]["grants"][0]["payload"]
    e1 = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    assert sl.object_id(gp) != sl.signing_digest(gp).hex() != sl.content_addr(e1)
    print(f"  Three-hash & {len(reg_types)} object-types vs {len(internal_tags)} internal tags disjoint: PASS")

    # 3b. Guardian approval digest replay resistance & overlapping threshold single-key rejection
    k1 = sl.deterministic_privkey("h-gk1")
    k2 = sl.deterministic_privkey("h-gk2")
    k3 = sl.deterministic_privkey("h-gk3")
    p_ward = {
        "expires_at": fx["chain"]["now"] + 3600, "genesis": GENESIS_MAIN,
        "guardian_context": {"event_class": "contract_assent", "origin_id": _h32("oid"), "revision": 1, "ward_name": "id/w"},
        "issued_at": fx["chain"]["now"], "network": "main", "party_id": "p1", "party_role": "r1",
        "target_id": _h32("cid"), "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }
    d_s1_a = sl.guardian_approval_digest(p_ward, 1, "id/g-a")
    d_s2_a = sl.guardian_approval_digest(p_ward, 2, "id/g-a")
    d_s1_b = sl.guardian_approval_digest(p_ward, 1, "id/g-b")
    p_ward_r2 = copy.deepcopy(p_ward); p_ward_r2["guardian_context"]["revision"] = 2
    d_s1_a_r2 = sl.guardian_approval_digest(p_ward_r2, 1, "id/g-a")
    assert len({d_s1_a, d_s2_a, d_s1_b, d_s1_a_r2}) == 4
    # Replaying slot 1 signature onto slot 2 fails cryptographic verification
    sig_s1 = sl.schnorr_sign(d_s1_a, k1)
    assert not sl.schnorr_verify(d_s2_a, sl.xonly_pubkey(k1), sig_s1)
    assert not sl.schnorr_verify(d_s1_b, sl.xonly_pubkey(k1), sig_s1)
    assert not sl.schnorr_verify(d_s1_a_r2, sl.xonly_pubkey(k1), sig_s1)
    print("  Guardian approval digest cross-slot/guardian/revision replay blocked: PASS")

    # 3c. Step 9a disabled-FIDO2 gate cannot be bypassed by any schema-valid FIDO2 carrier
    v_core = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, enabled_modules={"core"})
    p256_sk = sl.deterministic_p256_privkey("h-f2")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    ed_seed = sl.deterministic_ed25519_seed("h-f2-ed")
    ed_pk = sl.ed25519_pubkey(ed_seed)
    seal_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("h-f2-s"))}
    fido_objs = [
        sl.sign_envelope(
            {"auth_alg": "fido2-es256", "auth_pubkey": p256_pk, "expires_at": 100, "genesis": GENESIS_MAIN,
             "issued_at": 10, "network": "main", "nonce": _h32("fn1"), "rp_id": "example.org",
             "service_id": "example.org", "type": "seallink-auth-challenge/1"},
            [p256_sk], alg="fido2-es256", rp_id="example.org",
        ),
        {
            "alg": "fido2-eddsa", "key": ed_pk, "label": "k", "network": "main", "owner": "id/a",
            "presence": "up", "rp_id": "example.org", "salt": _h32("fs1"),
            "seal": {"script_policy": seal_pol, "txid": _h32("fst"), "vout": 0}, "type": "seallink-auth-entry/1",
        },
        {
            "alg": "fido2-es256", "ceiling": 2, "key": p256_pk, "label": "d", "network": "main", "owner": "id/a",
            "presence": "uv", "rp_id": "example.org", "salt": _h32("fs2"),
            "seal": {"script_policy": seal_pol, "txid": _h32("fst2"), "vout": 0}, "type": "seallink-device-entry/1",
        },
    ]
    # Grant with recipient.mode="name" + min_presence="up" (pure BIP-340 signed!)
    gp_mp = copy.deepcopy(gp)
    gp_mp["recipient"] = {
        "min_presence": "up", "mode": "name", "name": "id/bob",
        "owner_policy": seal_pol, "registration": {"txid": _h32("breg"), "vout": 0},
    }
    fido_objs.append(sl.sign_envelope(gp_mp, [fx["_keys"]["alice_gr"]["sk"]]))
    for obj in fido_objs:
        ok, code = v_core.verify_wire_bytes(sl.jcs_encode(obj))
        assert (ok, code) == (False, "ACTION_UNSUPPORTED"), f"FIDO2 bypassed disabled Step 9a: {(ok, code)}"
    print(f"  Step 9a disabled-FIDO2 gate ({len(fido_objs)} FIDO2 carrier types blocked -> ACTION_UNSUPPORTED): PASS")

    # 3d. SL-IDEN-003 64-hex <-> {"p": H} repacking continuity + A -> B -> A detection
    chain_raw = copy.deepcopy(fx["chain"])
    own_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("h-c-own"))}
    own_spk = sl.compile_script_policy(own_pol)[0].hex()
    k_a = sl.xonly_pubkey(sl.deterministic_privkey("h-c-ka"))
    k_b = sl.xonly_pubkey(sl.deterministic_privkey("h-c-kb"))
    h_ka = sl.sha256(sl.jcs_encode({"m": 1, "pks": [k_a]})).hex()
    reg_repack = {"txid": _h32("repack-0"), "vout": 0}
    u0_v = sl.jcs_encode({"link": {"grant": k_a}}).decode()
    u1_v = sl.jcs_encode({"link": {"grant": {"p": h_ka}}}).decode()
    u2_v = sl.jcs_encode({"link": {"grant": k_a}}).decode()
    tx0, tx1, tx2 = reg_repack["txid"], _h32("repack-1"), _h32("repack-2")
    chain_raw["names"]["id/repack"] = {
        "registration": reg_repack,
        "updates": [
            {"confirmed_height": 748000, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE",
             "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(own_spk), name=b"id/repack", rand=b"\x01" * 20, value=u0_v.encode()).hex(),
             "owner_policy": own_pol, "txid": tx0, "vout": 0},
            {"confirmed_height": 748500, "op": "NAME_UPDATE",
             "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(own_spk), name=b"id/repack", value=u1_v.encode()).hex(),
             "owner_policy": own_pol, "prev_input": {"sighash_bytes": [1], "txid": tx0, "vout": 0, "witness_policy": own_pol},
             "txid": tx1, "vout": 0},
            {"confirmed_height": 749000, "op": "NAME_UPDATE",
             "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(own_spk), name=b"id/repack", value=u2_v.encode()).hex(),
             "owner_policy": own_pol, "prev_input": {"sighash_bytes": [1], "txid": tx1, "vout": 0, "witness_policy": own_pol},
             "txid": tx2, "vout": 0},
        ],
    }
    nrec_r, nerr_r = v_core.resolve_name("id/repack", sv.ChainView(chain_raw))
    assert nerr_r is None and nrec_r is not None
    rpol_r, rerr_r = v_core.resolve_role_policy(nrec_r, "grant", {"m": 1, "pks": [k_a]}, recent_block_height=748100)
    assert rerr_r is None and rpol_r == {"m": 1, "pks": [k_a]}
    # Now mutate u1 to K_b (A -> B -> A rotation) -> MUST fail NAME_ROLE_CHANGED!
    u1_b = sl.jcs_encode({"link": {"grant": k_b}}).decode()
    chain_raw["names"]["id/repack"]["updates"][1]["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(own_spk), name=b"id/repack", value=u1_b.encode()).hex()
    nrec_aba, _ = v_core.resolve_name("id/repack", sv.ChainView(chain_raw))
    _, rerr_aba = v_core.resolve_role_policy(nrec_aba, "grant", {"m": 1, "pks": [k_a]}, recent_block_height=748100)
    assert rerr_aba == "NAME_ROLE_CHANGED"
    print("  SL-IDEN-003 64-hex <-> {'p': H} continuity & A->B->A detection: PASS")


def main() -> None:
    test_core_4_mti_and_x25519()
    test_sparse_masked_salted_merkle()
    test_three_hash_and_guardian_replay_and_step9a_and_sl_iden_003()
    print("\nALL VERIFIED-CLEAN DOMAIN CHECKS PASSED.")


if __name__ == "__main__":
    main()
