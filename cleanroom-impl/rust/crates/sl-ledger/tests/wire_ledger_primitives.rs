//! Ledger-primitive items of `vectors/wire-jcs-and-hashes.json#/artifact_and_log_primitives`:
//! `loc_type_frames` (SLNK locator framing) and `auxpow_parent_is_auxpow_reject` (`CAuxPow`).

mod common;

use common::*;
use sl_ledger::hashes::to_hex;
use sl_ledger::*;

#[test]
fn loc_type_frames() {
    let v = load_json("vectors/wire-jcs-and-hashes.json");
    let mut t = Tally::new("artifact_and_log_primitives.loc_type_frames");
    for item in arr(&v["artifact_and_log_primitives"]["loc_type_frames"]) {
        let id = s(&item["id"]);
        let action = parse_action(&item["action"]);
        let commitment: [u8; 32] = hex(&item["commitment"]).try_into().unwrap();
        let loc = item["loc_type_byte"].as_u64().unwrap() as u8;
        let locator = hex(&item["locator_hex"]);
        let pointer: Option<[u8; 32]> = if locator.is_empty() {
            None
        } else {
            Some(locator.clone().try_into().unwrap())
        };
        // Encode from fields.
        let script = encode_standard_frame(action, &commitment, loc, pointer.as_ref())
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(
            to_hex(&script),
            s(&item["script_pubkey_hex"]),
            "{id} encode"
        );
        // Decode back.
        match decode_opreturn(&script).unwrap() {
            OpReturnDecode::Slnk(SlnkFrame::Standard {
                action: a,
                commitment: c,
                loc_type: l,
                pointer: p,
            }) => {
                assert_eq!(
                    (a, c, l, p),
                    (action, commitment, loc, pointer),
                    "{id} decode"
                );
            }
            other => panic!("{id}: {other:?}"),
        }
        assert_eq!(script.len(), if loc == 0 { 42 } else { 74 }, "{id} size");
        t.ok();
    }
    assert_eq!(t.passed, 6);
}

#[test]
fn auxpow_parent_is_auxpow_reject() {
    let v = load_json("vectors/wire-jcs-and-hashes.json");
    let item = &v["artifact_and_log_primitives"]["auxpow_parent_is_auxpow_reject"];
    let mut t = Tally::new("artifact_and_log_primitives.auxpow_parent_is_auxpow_reject");
    let params = NamecoinParams::for_network(s(&item["network"])).unwrap();
    let header = BlockHeader::from_hex(s(&item["header_hex"])).unwrap();
    let height = item["height"].as_u64().unwrap();
    let aux = AuxPow::from_json(&item["auxpow"]).unwrap();
    assert!(header.is_auxpow());
    assert_eq!(header.chain_id(), 1);
    assert!(aux.parent_header.is_auxpow());
    // CAuxPow::check rejects a parent header carrying VERSION_AUXPOW before anything else.
    assert_eq!(
        aux.check(&header.hash(), header.chain_id(), &params),
        Err(AuxPowError::ParentIsAuxpow)
    );
    let e = check_header_standalone(&params, height, &header, Some(&aux), None, None).unwrap_err();
    assert!(
        matches!(e, HeaderError::Auxpow(ref m) if m == "ParentIsAuxpow"),
        "{e:?}"
    );
    assert_eq!(e.to_ledger_error().code, codes::TICKET_PROOF_INVALID);
    // Clearing only the parent's bit 8 removes that specific refusal (control).
    let mut ctl = aux.clone();
    ctl.parent_header.version &= !header::VERSION_AUXPOW;
    assert_ne!(
        ctl.check(&header.hash(), header.chain_id(), &params),
        Err(AuxPowError::ParentIsAuxpow)
    );
    t.ok();
}
