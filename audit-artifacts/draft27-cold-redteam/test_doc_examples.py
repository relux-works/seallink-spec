"""Draft 27 documentation examples. Run via run_all.sh for a hash-pinned checkout and venv."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "tools/seallink_ref.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as wire
import seallink_verifier as verifier
from verify_rc1_gate import normalize_normative_file


def read_json(rel):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Examples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not verifier.jsonschema_available():
            raise RuntimeError("The reference must load its Draft 2020-12 validator")

    def schema(self, ref, value, expected=None):
        self.assertEqual(verifier.validate_against_schema(ref, value, require_jsonschema=True),
                         expected, msg=ref)

    def test_D1_clause_prose(self):
        """A literal UTF-8 word and LF survive the documented clause round trip."""
        v = verifier.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)
        for sep, encoded in [("\n", r"\n"), (" ", " ")]:
            obj = {"title": "Terms", "text": "café" + sep + "two"}
            expected = ('{"text":"café' + encoded + 'two","title":"Terms"}').encode()
            self.schema("contract.schema.json#/$defs/ClauseObject", obj)
            self.assertEqual(wire.jcs_encode(obj, allow_lf_paths=wire.CLAUSE_LF_PATHS), expected)
            self.assertEqual(v.verify_wire_bytes(expected, allow_untyped=True), (True, obj))
        self.schema("contract.schema.json#/$defs/ClauseObject", {"title": "one\ntwo"}, "WIRE_MEMBER")

    def test_D2_scripts(self):
        """Compare two documented output encodings; neither submits a transaction."""
        self.assertEqual(wire.P2A_SCRIPTPUBKEY, bytes.fromhex("51 02 4e 73"))
        # The compressed secp256k1 base point is a fixed public test input.
        policy = {"kind": "key", "pk": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}
        self.schema("common.schema.json#/$defs/P2wpkhScriptPolicy", policy)
        script, witness = wire.compile_script_policy(policy)
        self.assertIsNone(witness)
        self.assertEqual(script.hex(), "0014751e76e8199196d454941c45d1b3a323f1433bd6")

    def test_D3_class_vocabulary(self):
        """Card and origin member names overlap; their class vocabularies differ."""
        origin = "origin.schema.json#/properties/payload/properties/origin_class"
        card = "card.schema.json#/properties/kind"
        for label in ("person", "agent", "organization"):
            self.schema(origin, label)
            self.schema(card, label)
        self.schema(card, "service")
        self.schema(origin, "service", "WIRE_MEMBER")
        self.schema(origin, "unverified", "WIRE_MEMBER")

    def test_D4_log_names(self):
        """Independently encode an initial descriptor for each documented role."""
        identifiers = set()
        genesis, registration, seal = "00"*32, "11"*32, "22"*32
        tag = hashlib.sha256(b"seallink-log-id/1").digest()
        for role in ("notary", "release", "cred"):
            self.schema("log.schema.json#/$defs/LogRole", role)
            expected_json = (
                '{"genesis":"' + genesis + '","genesis_seal_outpoint":{"txid":"' + seal
                + '","vout":1},"issuer_name":"id/example","issuer_registration":{"txid":"'
                + registration + '","vout":0},"network":"regtest","role":"' + role + '"}'
            ).encode("ascii")
            actual = wire.compute_log_id("regtest", genesis, role, "id/example",
                                         {"txid": registration, "vout": 0}, {"txid": seal, "vout": 1})
            self.assertEqual(actual, sha(tag + tag + expected_json))
            identifiers.add(actual)
        self.assertEqual(len(identifiers), 3)

    def test_D5_mail_page(self):
        """The page examples resolve through the action registry; the empty result has fixed bytes."""
        action, = [a for a in read_json("registry/actions.json")["actions"] if a["action"] == "mail/list"]
        self.assertEqual(action["args_schema"], "schemas/profile-mail.schema.json#/$defs/MailListArgs")
        self.assertEqual(action["result_schema"], "schemas/profile-mail.schema.json#/$defs/MailListResult")
        snap = "33"*32
        self.schema(action["args_schema"], {"folder": "inbox", "page": 0})
        self.schema(action["args_schema"], {"folder": "inbox", "page": 1, "snapshot_id": snap})
        self.schema(action["args_schema"], {"folder": "inbox", "page": 1}, "WIRE_MEMBER")
        result = {"snapshot_id": snap, "page": 0, "has_more": False, "messages": []}
        self.schema(action["result_schema"], result)
        expected = ('{"has_more":false,"messages":[],"page":0,"snapshot_id":"' + snap + '"}').encode()
        self.assertEqual(wire.jcs_encode(result), expected)
        self.assertEqual(wire.sha256(wire.jcs_encode(result)).hex(), sha(expected))

    def test_D6_release_examples(self):
        """Reproduce the published worked bytes and checksums, and validate the claimed schema census."""
        spec = (ROOT / "CONFORMANCE.md").read_text(encoding="utf-8")
        golden = spec.split("**Worked mini-golden", 1)[1].split("#### Attestation Payload", 1)[0]
        tag = "v0.0.0-example.1"
        md = b'- **Version:** `0.0.0-example.1`\n'
        norm_md = b'- **Version:** `<RELEASE_VERSION>`\n'
        head = b'# SealLink Conformance Vector Runner Contract (`v0.0.0-example.1`)\n'
        norm_head = b'# SealLink Conformance Vector Runner Contract (`<RELEASE_TAG>`)\n'
        schema = b'{"$id":"https://seallink.org/releases/v0.0.0-example.1/schemas/common.schema.json"}\n'
        norm_schema = b'{"$id":"https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json"}\n'
        printed_hashes = re.findall(r"sha256 = ([0-9a-f]{64})", golden)
        examples = [("schemas/common.schema.json", schema, norm_schema),
                    ("CONFORMANCE.md", md, norm_md), ("vectors/RUNNERS.md", head + md, norm_head + norm_md)]
        self.assertEqual(printed_hashes, [sha(normalized) for _, _, normalized in examples])
        for path, raw, expected in examples:
            self.assertEqual(normalize_normative_file(path, raw, tag), expected)
        manifest = f"a.md:{sha(norm_md)}\nb.json:{sha(norm_schema)}\n".encode()
        self.assertIn(manifest.decode().replace("\n", r"\n"), golden)
        tree_digest, = re.findall(r"tree digest `([0-9a-f]{64})`", golden)
        self.assertEqual(sha(manifest), tree_digest)
        self.assertNotEqual(sha(manifest[:-1]), tree_digest)
        self.assertEqual(len(list((ROOT / "registry").glob("*.json"))), 10)
        for rel, count in (("schemas", 15), ("conformance/schemas", 2)):
            paths = sorted((ROOT / rel).glob("*.schema.json"))
            self.assertEqual(len(paths), count)
            for path in paths:
                doc = read_json(path)
                self.assertEqual(doc["$schema"], "https://json-schema.org/draft/2020-12/schema")
                Draft202012Validator.check_schema(doc)


if __name__ == "__main__":
    unittest.main(verbosity=2)
