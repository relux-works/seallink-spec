#!/usr/bin/env python3
"""Build or replay the portable SPEC-03 and SPEC-06 Core authority suite.

Only generation creates deterministic public test keys. Replay consumes exact
signed bytes, proofs, active-chain snapshots and operation sequences (§5.7).
"""
from __future__ import annotations

import argparse
import base64
import copy
import functools
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_controller_continuity_v2_suite as cv
import build_pqc_wire_v2_suite as wire
import build_refusal_matrix as matrix
import seallink_ref as sl
import seallink_verifier as sv

ROOT = Path(__file__).resolve().parent.parent
SUITE_NAME = "core-authority-v2.json"
NOW = 1765756800
SCOPE = (cv.NETWORK, cv.GENESIS)
COMMON = {"network": cv.NETWORK, "genesis": cv.GENESIS}
ML, SLH = wire.MANDATORY
J = dict[str, Any]
encoded = wire.fixture_json_bytes
digest = cv.digest


def h(label: str) -> str:
    return hashlib.sha256(("seallink-4a/" + label).encode()).hexdigest()


JOURNAL_ID = h("journal")
TARGET = "station:id/station:jobs"
ARGUMENTS = {"task_id": "demo", "brief_sha256": h("task"), "max_duration_sec": "90"}
QUOTA = {"kind": "seallink/count", "resource": TARGET, "unit": "starts", "window": "term", "max": "1"}
DEBIT = {"account": "own", "scope": "grant", **{k: v for k, v in QUOTA.items() if k != "max"}, "bucket_id": "term", "amount": "1"}
INPUT = {k: v for k, v in DEBIT.items() if k not in ("account", "bucket_id")}
LINE = {**{k: v for k, v in DEBIT.items() if k not in ("amount", "bucket_id")}, "reserved": "1", "settled": "1", "released": "0"}
MAIL = {"action": "mail/read", "target": "mailbox:id/client:work"}
MAIL_ARGS = {"folder": "Inbox", "message_id": "one"}
AFF_MISSING, AFF_INVALID = "AFFILIATION_UNAVAILABLE", "AFFILIATION_INVALID"
SPENT, DOWN = "SEAL_SPENT", "SEAL_UNAVAILABLE"
CLOSED, ENDED, BROKEN = "GRANT_CLOSED", "SUBJECT_ENDED", "CRED_ISSUER_CLOSED"
ROLLBACK, MISMATCH = "MANIFEST_ROLLBACK", "MANIFEST_MISMATCH"
REPLAY, FENCED, LOST = "INVOKE_REPLAY", "JOURNAL_FENCED", "JOURNAL_LOST"


def without(obj: J, *names: str) -> J:
    return {k: v for k, v in obj.items() if k not in names}


# Self-contained schema snapshots. The old reader sees only the baseline
# payload or the same payload with one added field. No source checkout,
# secret key, signer or mutable current schema participates in this control.
FROZEN_GRANT = json.loads(r'''{
  "$ref": "#/$defs/GrantPayloadV2",
  "$defs": {
    "GrantPayloadV2": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "type",
        "network",
        "genesis",
        "actor_id",
        "controller_epoch",
        "role_policy_sha256",
        "recipient",
        "capabilities",
        "not_before_height",
        "not_after_height",
        "recent_block",
        "revocation"
      ],
      "properties": {
        "type": {
          "const": "seallink-grant/2"
        },
        "network": {
          "const": "namecoin:main"
        },
        "genesis": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$",
          "minLength": 64,
          "maxLength": 64
        },
        "actor_id": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$",
          "minLength": 64,
          "maxLength": 64
        },
        "controller_epoch": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "role_policy_sha256": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$",
          "minLength": 64,
          "maxLength": 64
        },
        "recipient": {
          "$ref": "#/$defs/ActorRefV2"
        },
        "capabilities": {
          "type": "array",
          "minItems": 1,
          "maxItems": 64,
          "items": {
            "$ref": "#/$defs/CapabilityV2"
          }
        },
        "not_before_height": {
          "type": "integer",
          "minimum": 0,
          "maximum": 9007199254740991
        },
        "not_after_height": {
          "type": "integer",
          "minimum": 0,
          "maximum": 9007199254740991
        },
        "recent_block": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$",
          "minLength": 64,
          "maxLength": 64
        },
        "revocation": {
          "$ref": "#/$defs/OutpointV2"
        },
        "terms_text": {
          "type": "string",
          "minLength": 1,
          "maxLength": 210000
        }
      }
    },
    "ActorRefV2": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "actor_id",
        "controller_epoch",
        "policy_sha256"
      ],
      "properties": {
        "actor_id": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$",
          "minLength": 64,
          "maxLength": 64
        },
        "controller_epoch": {
          "type": "integer",
          "minimum": 1,
          "maximum": 9007199254740991
        },
        "policy_sha256": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$",
          "minLength": 64,
          "maxLength": 64
        }
      }
    },
    "CapabilityV2": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "action",
        "target"
      ],
      "properties": {
        "action": {
          "type": "string",
          "pattern": "^[a-z0-9][a-z0-9._-]*(/[a-z0-9._-]+)+$",
          "maxLength": 128
        },
        "target": {
          "type": "string",
          "minLength": 1,
          "maxLength": 1024
        }
      }
    },
    "OutpointV2": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "txid",
        "vout"
      ],
      "properties": {
        "txid": {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$",
          "minLength": 64,
          "maxLength": 64
        },
        "vout": {
          "type": "integer",
          "minimum": 0,
          "maximum": 4294967295
        }
      }
    },
    "PqThresholdPolicyV2": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "alg",
        "m",
        "pks"
      ],
      "properties": {
        "alg": {
          "enum": [
            "ml-dsa-44",
            "ml-dsa-65",
            "ml-dsa-87",
            "slh-dsa-sha2-128s",
            "slh-dsa-sha2-192s",
            "p256+ml-dsa-65",
            "ssh-mldsa44-ed25519",
            "bip340",
            "p256",
            "ed25519",
            "ssh-ed25519",
            "fido2-es256",
            "fido2-eddsa"
          ]
        },
        "m": {
          "$ref": "#/$defs/PositiveUint53"
        },
        "pks": {
          "type": "array",
          "minItems": 1,
          "maxItems": 16,
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 24000
          }
        }
      },
      "allOf": [
        {
          "if": {
            "properties": {
              "alg": {
                "const": "ml-dsa-44"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 16
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "ml-dsa-65"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 16
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "ml-dsa-87"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 12
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "slh-dsa-sha2-128s"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 8
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "slh-dsa-sha2-192s"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 4
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "p256+ml-dsa-65"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 16
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "ssh-mldsa44-ed25519"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 16
              }
            }
          }
        }
      ]
    },
    "IndexedSignatureSetV2": {
      "type": "array",
      "minItems": 0,
      "maxItems": 32,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "i",
          "sig"
        ],
        "properties": {
          "i": {
            "type": "integer",
            "minimum": 0,
            "maximum": 9007199254740991
          },
          "sig": {
            "type": "string",
            "minLength": 1,
            "maxLength": 24000
          }
        }
      }
    },
    "Hex64": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$",
      "minLength": 64,
      "maxLength": 64
    },
    "PositiveUint53": {
      "type": "integer",
      "minimum": 1,
      "maximum": 9007199254740991
    },
    "Uint53": {
      "type": "integer",
      "minimum": 0,
      "maximum": 9007199254740991
    },
    "EnvelopeV2": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "payload",
        "policy",
        "sigs"
      ],
      "properties": {
        "payload": {
          "$ref": "#/$defs/GrantPayloadV2"
        },
        "policy": {
          "$ref": "#/$defs/PqThresholdPolicyV2"
        },
        "sigs": {
          "$ref": "#/$defs/IndexedSignatureSetV2"
        }
      }
    }
  }
}''')
FROZEN_MANIFEST = json.loads(r'''{
  "$ref": "#/$defs/ManifestPayloadV2",
  "$defs": {
    "ManifestPayloadV2": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "type",
        "network",
        "genesis",
        "actor_id",
        "controller_epoch",
        "role_policy_sha256",
        "seq"
      ],
      "properties": {
        "type": {
          "const": "seallink-manifest/2"
        },
        "network": {
          "enum": [
            "namecoin:main",
            "namecoin:regtest"
          ]
        },
        "genesis": {
          "$ref": "#/$defs/Hex64"
        },
        "actor_id": {
          "$ref": "#/$defs/Hex64"
        },
        "controller_epoch": {
          "$ref": "#/$defs/PositiveUint53"
        },
        "role_policy_sha256": {
          "$ref": "#/$defs/Hex64"
        },
        "seq": {
          "$ref": "#/$defs/PositiveUint53"
        },
        "mirror_endpoints": {
          "type": "array",
          "maxItems": 16,
          "items": {
            "$ref": "#/$defs/MirrorEndpoint"
          }
        },
        "sets": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "auth": {
              "$ref": "#/$defs/SetPinV2"
            },
            "members": {
              "$ref": "#/$defs/SetPinV2"
            },
            "card": {
              "$ref": "#/$defs/SetPinV2"
            },
            "devices": {
              "$ref": "#/$defs/SetPinV2"
            }
          }
        }
      }
    },
    "SetPinV2": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "root_sha256",
        "seq"
      ],
      "properties": {
        "root_sha256": {
          "$ref": "#/$defs/Hex64"
        },
        "seq": {
          "$ref": "#/$defs/PositiveUint53"
        }
      }
    },
    "PqThresholdPolicyV2": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "alg",
        "m",
        "pks"
      ],
      "properties": {
        "alg": {
          "enum": [
            "ml-dsa-44",
            "ml-dsa-65",
            "ml-dsa-87",
            "slh-dsa-sha2-128s",
            "slh-dsa-sha2-192s",
            "p256+ml-dsa-65",
            "ssh-mldsa44-ed25519",
            "bip340",
            "p256",
            "ed25519",
            "ssh-ed25519",
            "fido2-es256",
            "fido2-eddsa"
          ]
        },
        "m": {
          "$ref": "#/$defs/PositiveUint53"
        },
        "pks": {
          "type": "array",
          "minItems": 1,
          "maxItems": 16,
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 24000
          }
        }
      },
      "allOf": [
        {
          "if": {
            "properties": {
              "alg": {
                "const": "ml-dsa-44"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 16
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "ml-dsa-65"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 16
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "ml-dsa-87"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 12
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "slh-dsa-sha2-128s"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 8
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "slh-dsa-sha2-192s"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 4
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "p256+ml-dsa-65"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 16
              }
            }
          }
        },
        {
          "if": {
            "properties": {
              "alg": {
                "const": "ssh-mldsa44-ed25519"
              }
            }
          },
          "then": {
            "properties": {
              "pks": {
                "maxItems": 16
              }
            }
          }
        }
      ]
    },
    "IndexedSignatureSetV2": {
      "type": "array",
      "minItems": 0,
      "maxItems": 32,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "i",
          "sig"
        ],
        "properties": {
          "i": {
            "type": "integer",
            "minimum": 0,
            "maximum": 9007199254740991
          },
          "sig": {
            "type": "string",
            "minLength": 1,
            "maxLength": 24000
          }
        }
      }
    },
    "Hex64": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$",
      "minLength": 64,
      "maxLength": 64
    },
    "PositiveUint53": {
      "type": "integer",
      "minimum": 1,
      "maximum": 9007199254740991
    },
    "Uint53": {
      "type": "integer",
      "minimum": 0,
      "maximum": 9007199254740991
    },
    "MirrorEndpoint": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "url"
      ],
      "properties": {
        "url": {
          "$ref": "#/$defs/HttpsUri"
        },
        "tls_spki_sha256": {
          "$ref": "#/$defs/Hex64"
        }
      }
    },
    "HttpsUri": {
      "type": "string",
      "minLength": 9,
      "maxLength": 512,
      "pattern": "^https://[A-Za-z0-9._~:\\[\\]-]+(/[A-Za-z0-9._~:/?\\[\\]@!$&'()*+,;=%-]*)?$",
      "not": {
        "pattern": "\n"
      },
      "description": "Strict printable-ASCII HTTPS URI forbidding userinfo (@), '#' fragment, backslash, whitespace, non-ASCII, and query/fragment inside authority (SPEC-01 §7, D20-DEC-9)."
    },
    "EnvelopeV2": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "payload",
        "policy",
        "sigs"
      ],
      "properties": {
        "payload": {
          "$ref": "#/$defs/ManifestPayloadV2"
        },
        "policy": {
          "$ref": "#/$defs/PqThresholdPolicyV2"
        },
        "sigs": {
          "$ref": "#/$defs/IndexedSignatureSetV2"
        }
      }
    }
  }
}''')


@functools.cache
def l1_key(label: str) -> str:
    return sl.compressed_pubkey(sl.deterministic_privkey("pr4a-" + label))


def seal(label: str) -> J:
    policy = {"kind": "key", "pk": l1_key(label)}
    if label == "single":
        policy = {"kind": "branch", "template": "single_use_1_of_2",
                  "keys": {"issuer": l1_key("revoke"), "grantee": l1_key("consume")}}
    return {"txid": h(label + "-seal"), "vout": 0, "script_policy": policy}


def block(height: int) -> J:
    return {"confirmed_height": height, "block_hash": cv.h(f"block{height}")}


def create_seal(chain: J, label: str, height: int = 101) -> None:
    ref = seal(label)
    spk, _ = sl.compile_script_policy(ref["script_policy"])
    chain["txs"][ref["txid"]] = {**block(height), "inputs": [sv.make_segwit_input(h("fund" + label), 0)],
                                  "outputs": {"0": {"script_pubkey_hex": spk.hex(), "value_sat": 1000000}}}


def spend(chain: J, label: str, *, height: int = 109, branch: int = 0, addr: str = "",
          sighash: int = 1) -> str:
    ref = seal(label)
    txid = h(f"spend-{label}-{height}-{branch}-{addr}")
    output = chain["txs"][ref["txid"]]["outputs"]["0"]
    output["spent_by_txid"] = txid
    if label == "single":
        vin = sv.make_single_use_spend_input(ref, branch, sighash=sighash)
    else:
        vin = sv.make_segwit_input(ref["txid"], 0, witness_extra=[ref["script_policy"]["pk"]],
                                    prevout_script_pubkey_hex=output["script_pubkey_hex"])
    script = "6a05534c4e4b112201" + addr + "00" if addr else "0014" + h(txid)[:40]
    chain["txs"][txid] = {**block(height), "inputs": [vin], "outputs": {
        "0": {"script_pubkey_hex": script, "value_sat": 0 if addr else 900000}}}
    return txid


def proof(owner: J, kind: str, entry: J, **changes: Any) -> J:
    depth = {"auth": 16, "members": 34}[kind]
    root, paths = sl.build_salted_set_merkle([entry], depth=depth, mask_seed=bytes.fromhex(h(digest(entry))))
    head = {"type": "seallink-set-head/2", **owner, "seq": 1, "merkle_root": root, "set_kind": kind, **changes}
    return {"head": head, "entry": entry, "proof": next(iter(paths.values()))}


class Actor(cv.Scenario):
    """A PR 3 registration with its own L1 name, independent policies and optional set pin."""

    def __init__(self, alg: str, role: str) -> None:
        self.name = "id/" + role
        super().__init__(alg)
        self.pin: J | None = None
        self.previous_pins: list[J] = []

    def pid(self, label: str) -> str:
        return super().pid(self.name + "/" + label)

    def sign(self, label: str, payload: J) -> J:
        return super().sign(self.name + "/" + label, payload)

    def anchor(self, value: J, *, raw_root: bool = False, **changes: Any) -> None:
        head = value["head"]
        root = head["merkle_root"] if raw_root else digest(head)
        pin = {"root_sha256": root, "seq": head["seq"], **changes}
        self.pin = self.manifest(sets={head["set_kind"]: pin})

    def bind(self, chain: J, transition: str = "") -> J:
        """Materialize the exact name and transaction indexes in the shared ChainView."""
        name = self.name
        policy = {"kind": "key", "pk": l1_key(name)}
        history = self.previous_pins + [self.pin]
        registration = {"txid": h(name + self.first + digest(history[0] or {})), "vout": 0}
        extra = [{"txid": h(name + digest(pin)), "confirmed_height": 102 + 2 * i, "value": cv.name_value(self.first, pin),
                  "owner_policy": {"kind": "key", "pk": l1_key(name + "-cert-" + str(i))}}
                 for i, pin in enumerate(history[1:])]
        if transition:
            if transition == "end":
                ctrl = self.record(self.first, "R", terminated=True)
            elif transition.startswith("rotate-"):
                role = transition.removeprefix("rotate-")
                ctrl = self.record(self.first, roles={**self.roles, role: self.pid("new-" + role)})
            elif transition == "new-control":
                ctrl = self.record(self.first, control="B")
                self.detached(ctrl, "B")
            else:
                ctrl = self.record(self.first, control="B", controller_epoch=2)
                self.detached(ctrl, "B")
            extra.append({"txid": h(name + ctrl), "confirmed_height": 108, "value": cv.name_value(ctrl),
                          "owner_policy": {"kind": "key", "pk": l1_key(name + "-next")}})
        rec = sv.make_name_history(name, registration, policy, cv.name_value(self.first, history[0]),
                                   first_height=100, first_only=True, firstupdate_self_funded=True, extra_updates=extra)
        chain["names"][name] = rec
        txs = chain["txs"]
        salt = hashlib.sha256(f"seallink-rand:{name}:{registration['txid']}".encode()).digest()[:20]
        spk, _ = sl.compile_script_policy(policy)
        script = sl.encode_name_output("NAME_NEW", spk, hash20=sl.hash160(salt + name.encode())).hex()
        prev = h("new-" + name)
        txs[prev] = {**block(88), "version": 0x7100, "inputs": [sv.make_segwit_input(h("fund-" + name), 0)],
                     "outputs": {"0": {"script_pubkey_hex": script, "value_sat": 1000000}}}
        for update in rec["updates"]:
            update.update(block(update["confirmed_height"]), version=0x7100,
                          prev_input={"txid": prev, "vout": 0, "sighash_bytes": [1], "witness_policy": policy})
            out = txs[prev]["outputs"]["0"]
            out["spent_by_txid"] = update["txid"]
            vin = sv.make_segwit_input(prev, 0, witness_extra=[policy["pk"]], prevout_script_pubkey_hex=out["script_pubkey_hex"])
            prev, policy = update["txid"], update["owner_policy"]
            txs[prev] = {**block(update["confirmed_height"]), "version": 0x7100, "inputs": [vin],
                         "outputs": {"0": {"script_pubkey_hex": update["output_script_hex"], "value_sat": 1000000}}}
        txs.update(self.txs)
        return {"name": name, "proof_bundle": self.proofs}


def device(alg: str, label: str) -> J:
    policy = cv.key(alg, "4a-" + label)[0]
    return {"alg": alg, "pk": policy["pks"][0]}


@functools.cache
def sign_device(alg: str, label: str, raw: bytes) -> J:
    return sl.sign_v2_envelope(json.loads(raw), device(alg, label), {0: cv.key(alg, "4a-" + label)[1]})


class Fixture:
    """Each actor, direct signer and seal controls a different capability."""

    def __init__(self, alg: str = ML, namespace: str = "") -> None:
        self.alg = alg
        self.issuer, self.member, self.org = (Actor(alg, namespace + a) for a in ("issuer", "member", "org"))
        self.executor = {"actor_id": h("executor"), "controller_epoch": 1, "policy_sha256": digest(device(alg, "executor"))}
        self.recipient = {"actor_id": self.member.actor, "controller_epoch": 1}
        self.auth = proof(self.member.common, "auth", {
            "type": "seallink-auth-entry/2", **self.member.common, "salt": h("auth"), "label": "work",
            "key": device(alg, "caller"), "seal": seal("auth")})
        self.members = proof(self.org.common, "members", {
            "type": "seallink-member-entry/2", **COMMON, "salt": h("member"), "org_actor_id": self.org.actor,
            "org_controller_epoch": 1, "member_actor_id": self.member.actor, "member_controller_epoch": 1,
            "roles": ["editor", "reader"], "seal": seal(namespace + "members")})
        self.member.anchor(self.auth)
        self.org.anchor(self.members)
        self.subject = {"relation": "member-of", "peer_actor_id": self.org.actor, "peer_controller_epoch": 1,
                        "member_entry_id": digest(self.members["entry"]), "roles": ["editor", "reader"]}
        self.reciprocal = self.statement(seal=seal(namespace + "statement"))
        self.aff = {"org_actor_id": self.org.actor, "org_controller_epoch": 1,
                    "member_entry_id": digest(self.members["entry"]), "reciprocal_statement_id": digest(self.reciprocal["payload"]),
                    "required_roles": ["editor", "reader"]}

    def statement(self, **edits: Any) -> J:
        payload = {"type": "seallink-statement/2", **self.member.common, "role_policy_sha256": self.member.pid("manifest"),
                   "seq": 1, "not_before": 100, "not_after": 120, "statement_kind": "identity-link",
                   "subject": self.subject, **edits}
        return self.member.sign("manifest", payload)

    def transport(self, transport: str, alg: str, data: str, **edits: Any) -> J:
        purpose = {"ml-kem-768": "kem", "x25519+ml-kem-768": "kem", "x25519": "kem",
                   "sha256-spki": "tls_pin", "sha256-fingerprint": "identity"}.get(alg, "signing")
        payload = {"purpose": purpose, "type": "seallink-transport-binding/2", **self.member.common, "role_policy_sha256": self.member.pid("manifest"),
                   "seq": 1, "not_before": 100, "not_after": 120, "transport": transport, "key_alg": alg, "key_data": data,
                   "endpoint": "chat.example/primary", **edits}
        return self.member.sign("manifest", payload)

    def grant(self, *, affiliated: bool = False, auth: bool = False, single: bool = False, **edits: Any) -> J:
        label = "single" if single else "grant"
        recipient = {"mode": "auth_set", "label": "work"} if auth else {"policy_sha256": digest(device(self.alg, "caller"))}
        payload = {"executor": self.executor, "recipient": {**self.recipient, **recipient},
                   "revocation": {"mode": "seal", "kind": "single_use" if single else "revocable", "seal": seal(label)},
                   "capabilities": [{"action": "agent/brief", "target": TARGET}], "quotas": [QUOTA],
                   "not_before_height": 100, "not_after_height": 112, "min_depth": 1}
        if affiliated:
            payload["affiliation_ref"] = self.aff
        return self.issuer.role("grant", **{**payload, **edits})

    def invoke(self, grant: J, *, caller: str = "caller", omit: tuple[str, ...] = (), **edits: Any) -> J:
        payload = {"type": "seallink-invocation/2", **self.member.common, "caller_policy_sha256": digest(device(self.alg, caller)),
                   "grant_id": digest(grant["payload"]), "action": "agent/brief", "target": TARGET,
                   "arguments": ARGUMENTS, "arguments_sha256": digest(ARGUMENTS), "nonce": h("nonce"),
                   "issued_at": NOW - 10, "expires_at": NOW + 100, "executor_actor_id": self.executor["actor_id"], **edits}
        return sign_device(self.alg, caller, encoded(without(payload, *omit)))

    def receipt(self, invocation: J, *, signer: str = "executor", **edits: Any) -> J:
        payload = {"type": "seallink-receipt/2", **COMMON, "actor_id": self.executor["actor_id"], "controller_epoch": 1,
                   "executor_policy_sha256": digest(device(self.alg, signer)), "grant_id": invocation["payload"]["grant_id"],
                   "invocation_id": digest(invocation["payload"]), "result_sha256": h("result"),
                   "verdict": "ADMIT", "issued_at": NOW, "settlements": [LINE], **edits}
        return sign_device(self.alg, signer, encoded(payload))

    def view(self, *, tip: int = 110, now: int = NOW, **changes: str) -> J:
        blocks = {cv.h(f"block{i}"): i for i in range(88, tip + 1)}
        chain = matrix.sync_chain_tip({**COMMON, "now": now, "txs": {}, "names": {}, "blocks": blocks,
                                       "clock_source": "regtest_deterministic"}, tip, cv.h(f"block{tip}"))
        for label in ("grant", "members", "auth", "statement", "single"):
            create_seal(chain, label)
        actors = {"issuer": self.issuer, "recipient": self.member, "organization": self.org}
        pres = {k: actor.bind(chain, changes.get(k, "")) for k, actor in actors.items()}
        return copy.deepcopy({"chain": chain, "presentation": {
            **pres, "reciprocal_statement": self.reciprocal, "member_entry_proof": self.members, "auth_entry_proof": self.auth},
            "executor_cfg": {"executor": self.executor}})


def request(f: Fixture, grant: J, *, view: J | None = None, invocation: J | None = None, **changes: Any) -> J:
    if view is None and "affiliation_ref" in grant["payload"]:
        active = copy.deepcopy(f)
        current = certify(active.member, [active.reciprocal])[0]
        view = active.view()
        view["presentation"]["cert_proof"] = current
    return {**(view or f.view()), "grant": grant, "invocation": invocation or f.invoke(grant, **changes)}


def matrix_inputs():
    f = Fixture()
    grant = f.grant(affiliated=True)
    for code in (AFF_MISSING, AFF_INVALID):
        inp = request(f, grant)
        p = inp["presentation"]
        if code == AFF_MISSING:
            del p["reciprocal_statement"]
        else:
            p["member_entry_proof"]["proof"]["steps"][0]["hash"] = h("different")
        yield code, inp



def step(operation: str, params: J | None = None, code: str = "", write: str = "", *,
         invalid_request: bool = False, **opts: Any) -> J:
    # A structurally invalid call must still reach its verifier and produce
    # the exact refusal. All other calls require a valid ABI projection.
    if invalid_request:
        assert code
        opts["invalid_request"] = True
    return {"operation": operation, "inputs": params or {}, "code": code, "write": write, **opts}


def reserve(params: J, code: str = "", write: str | None = None, **opts: Any) -> J:
    if write is None:
        write = "" if code else "reservation"
    return step("reserve", params, code, write, **opts)


def settle(env: J, code: str = "", write: str | None = None, **opts: Any) -> J:
    if write is None:
        write = "" if code else "settlement"
    return step("settle", {"receipt": env}, code, write, **opts)


def bound(view: J, key: str = "recipient", **fields: Any) -> J:
    return {"chain": view["chain"], **view["presentation"][key], **fields}


_GROUPS = {
    "presentation": ("issuer", "recipient", "organization", "auth_entry_proof", "member_entry_proof",
                     "reciprocal_statement", "cert_proof"),
    "issuer": ("proof_bundle",), "recipient": ("proof_bundle",), "organization": ("proof_bundle",),
    "manager": ("proof_bundle", "statement", "cert_proof"),
    "chain": ("txs", "names", "blocks"), "proof_bundle": cv.MAPS,
}
_TABLES = {"txs", "names", *cv.MAPS}


def _transform(name: str, value: J, fn: Any) -> J:
    """Only the specified presentation containers indirect. Signed and application data stay literal."""
    if name in _TABLES:
        return {k: fn("literal", v) for k, v in value.items()}
    if name in _GROUPS:
        return {k: fn(k, v) if k in _GROUPS[name] else v for k, v in value.items()}
    return value


class Corpus:
    def __init__(self):
        self.data = {"suite": "core-authority-v2", "version": cv.VERSION,
                     "older_grant_schema": FROZEN_GRANT, "older_manifest_schema": FROZEN_MANIFEST,
                     "objects": {}, "cases": []}

    def intern(self, name: str, value: Any) -> str:
        obj = _transform(name, value, self.intern)
        addr = digest(obj)
        if addr not in self.data["objects"]:
            self.data["objects"][addr] = copy.deepcopy(obj)
        return addr

    def add(self, cid: str, *steps: J) -> None:
        calls = []
        for call in steps:
            refs = {k: self.intern(k, v) for k, v in call["inputs"].items()}
            calls.append({**call, "inputs": refs})
        code = calls[-1]["code"]
        self.data["cases"].append({"id": cid, "steps": calls, "expected_verdict": "REFUSE" if code else "PASS",
                                   "expected_refusal": code})


def record(kind: str, body: J, pos: int = 1, prev: str | None = None) -> J:
    return {"type": "seallink-journal-entry/2", "journal_id": JOURNAL_ID, "pos": pos,
            "prev_commitment": prev or initial_commitment(), "kind": kind, "body": body}


def tag_hash(tag: str, value: bytes) -> str:
    tag_digest = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_digest + tag_digest + value).hexdigest()


def initial_commitment() -> str:
    return tag_hash("seallink-journal-init/2", encoded({**COMMON, "journal_id": JOURNAL_ID}))


def step_commitment(prev: str, entry: J) -> str:
    return tag_hash("seallink-journal-step/2", bytes.fromhex(prev) + encoded(entry))


def unsigned_cases(c: Corpus, f: Fixture) -> None:
    # All four public readers enforce their own byte ceiling and type.
    head = {"actor_id": f.member.actor, "controller_epoch": 1, "seq": 1, "manifest_content_addr": h("head")}
    journal = record("manifest-head", head)
    for item, limit in ((f.auth["head"], 4096), (f.auth["entry"], 16384),
                        (f.members["entry"], 8192), (journal, 65536)):
        typ = item["type"]
        label = "A-" + typ[9:-2]
        c.add(label, step("unsigned", {"obj": item}, expected_type=typ))
        c.add(label + "-object", step("unsigned-object", {"obj": item}, expected_type=typ))
        c.add(label + "-wrong-type", step("unsigned", {"obj": item}, "WIRE_TYPE", expected_type="seallink-manifest/2"))
        larger = {**item, "padding": ""}
        larger["padding"] = "p" * (limit + 1 - len(encoded(larger)))
        c.add(label + "-oversize", step("unsigned", {"obj": larger}, "WIRE_SIZE", size=limit + 1))
        c.add(label + "-closed", step("unsigned", {"obj": {**item, "x": 1}}, "WIRE_MEMBER"))
    for mode in ("unsigned", "unsigned-object"):
        c.add("A-disabled-" + mode, step(mode, {"obj": journal}, "ACTION_UNSUPPORTED", disabled=True))
    c.add("A-signed-on-unsigned", step("unsigned", {"obj": f.grant()}, "WIRE_TYPE"))
    c.add("A-invalid-wire-time", step("wire", {"env": f.statement(not_after=100)}, "WIRE_INTEGER"))
    c.add("A-unsigned-on-signed", step("wire", {"env": journal}, "WIRE_TYPE"))
    c.add("A-noncanonical", step("unsigned", {"obj": journal}, "WIRE_NOT_CANONICAL", spaces=True))
    c.add("A-invalid-json", step("unsigned", {"obj": journal}, "WIRE_JSON", raw_hex="7b"))
    c.add("A-expected-none", step("unsigned", {"obj": journal}))
    c.add("A-no-member-coercion", step("unsigned-object", {"obj": []}, "WIRE_JSON", invalid_request=True))
    c.add("A-raw-wrapper-type", step("unsigned", {"obj": journal, "raw_override": []}, "WIRE_JSON", invalid_request=True))
    c.add("A-unsorted-roles", step("unsigned", {"obj": {**f.members["entry"], "roles": ["z", "a"]}}, "WIRE_CONSTRAINT"))
    for alg, pk, code in (("bip340", "a" * 64, "CRYPTO_POLICY_DENIED"), (ML, "AB", "WIRE_KEY"),
                          ("ssh-mldsa44-ed25519", "AA", "ACTION_UNSUPPORTED"), ("ml-kem-768", "AA", "WIRE_MEMBER")):
        obj = {**f.auth["entry"], "key": {"alg": alg, "pk": pk}}
        c.add("A-key-" + alg, step("unsigned", {"obj": obj}, code))
    c.add("A-strict-device-category", step("unsigned", {"obj": f.auth["entry"]}, "CRYPTO_POLICY_DENIED",
                                            policy_cfg={"min_device_pq_category": 5}))
    c.add("A-alias", step("unsigned", {"obj": {**f.auth["head"], "network": "regtest"}}, "WIRE_MEMBER"))


def set_cases(c: Corpus, f: Fixture) -> None:
    # The signed manifest authenticates the head. Each proof authenticates
    # just one tagged leaf. Neither check implies the seal remains unspent.
    view = f.view()
    for name, leaf, binding in (("auth", f.auth, "recipient"), ("members", f.members, "organization")):
        label = f"A-{f.alg}-{name}-"
        good = bound(view, binding, proof=leaf)
        c.add(label + "valid", step("set", good, write="manifest-head"), step("set", good))
        c.add(label + "disabled", step("set", good, "ACTION_UNSUPPORTED", disabled=True))
        bad = copy.deepcopy(good)
        bad["proof"]["proof"]["steps"][0]["hash"] = h("other-sibling")
        c.add(label + "path", step("set", bad, "AUTH_KEY_UNPINNED" if name == "auth" else AFF_INVALID))
        for part in ("root", "leaf_digest"):
            path = {**leaf["proof"], part: digest(leaf["entry"])}
            c.add(label + part, step("set", {**good, "proof": {**leaf, "proof": path}},
                                     "AUTH_KEY_UNPINNED" if name == "auth" else AFF_INVALID))
        short = copy.deepcopy(good)
        short["proof"]["proof"]["steps"].pop()
        c.add(label + "wrong-depth", step("set", short, "WIRE_MEMBER", invalid_request=True))
        c.add(label + "wrong-kind", step("set", {**good, "proof": {**leaf, "head": {
            **leaf["head"], "set_kind": "card"}}}, "WIRE_MEMBER", invalid_request=True))
        wrong = {**leaf, "head": {**leaf["head"], "seq": 2}}
        c.add(label + "wrong-seq", step("set", {**good, "proof": wrong}, MISMATCH))
        alt = copy.deepcopy(f)
        actor = alt.member if name == "auth" else alt.org
        actor.anchor(leaf, raw_root=True)
        c.add(label + "raw-root", step("set", bound(alt.view(), binding, proof=leaf), MISMATCH))
        actor.anchor(leaf, seq=2)
        c.add(label + "pin-seq", step("set", bound(alt.view(), binding, proof=leaf), MISMATCH))
        foreign = {**leaf, "head": {**leaf["head"], "actor_id": h("foreign")}}
        actor.anchor(foreign)
        c.add(label + "head-actor", step("set", bound(alt.view(), binding, proof=foreign), MISMATCH))
        bad_key = "actor_id" if name == "auth" else "org_actor_id"
        bad_leaf = proof(actor.common, name, {**leaf["entry"], bad_key: h("another")})
        actor.anchor(bad_leaf)
        c.add(label + "leaf-actor", step("set", bound(alt.view(), binding, proof=bad_leaf), MISMATCH))
        revoked = copy.deepcopy(good)
        spend(revoked["chain"], name)
        c.add(label + "spent", step("set", revoked, SPENT))
        shallow = copy.deepcopy(good)
        create_seal(shallow["chain"], name, 110)
        c.add(label + "exact-depth", step("set", shallow, write="manifest-head"))
        c.add(label + "shallow", step("set", shallow, DOWN, operator_min_depth=2))
        unconfirmed = copy.deepcopy(good)
        tx = unconfirmed["chain"]["txs"][seal(name)["txid"]]
        tx.pop("confirmed_height")
        tx.pop("block_hash")
        tx["in_mempool"] = True
        c.add(label + "unconfirmed", step("set", unconfirmed, DOWN))
        missing = copy.deepcopy(good)
        missing["proof_bundle"]["manifests"] = {}
        c.add(label + "missing", step("set", missing, "MANIFEST_UNAVAILABLE"))



# Literal canonical endpoints are the independent directory oracle. In
# particular a root slash before a query survives and query case matters.
_ENDPOINT_LITERALS = (
    ("https://chat.example?mode=Case", "https://chat.example?mode=Case"),
    ("https://CHAT.Example:443?mode=Case", "https://chat.example?mode=Case"),
    ("https://chat.example:443?mode=case", "https://chat.example?mode=case"),
    ("https://CHAT.Example:443/?mode=Case", "https://chat.example/?mode=Case"),
    ("HTTPS://CHAT.Example:8443?mode=Case", "https://chat.example:8443?mode=Case"),
    ("https://[2001:0DB8:0:0:0:0:0:1]:443?mode=Case", "https://[2001:db8::1]?mode=Case"),
    ("https://[2001:0DB8::1]:8443#A?b", "https://[2001:db8::1]:8443#A?b"),
    ("https://CHAT.Example:443/PaTh?mode=%43ase%2f#%61", "https://chat.example/PaTh?mode=Case%2F#a"),
    ("https://CHAT.Example:443/", "https://chat.example"),
    ("https://CHAT.Example:443?", "https://chat.example?"),
    ("https://CHAT.Example:443?u=/Aa#F", "https://chat.example?u=/Aa#F"),
    ("https://CHAT.Example:443/#F", "https://chat.example#F"),
    ("https://CHAT.Example:443#Frag/Path", "https://chat.example#Frag/Path"),
    ("https://CHAT.Example:443/other?mode=Case", "https://chat.example/other?mode=Case"),
)


def fixture_head(p: J) -> J:
    """Compute expected scope digests from the test vocabulary independently of the verifier."""
    if "transport" in p:
        literals = {"HTTPS://CHAT.Example:443/%70rimary": "https://chat.example/primary", **dict(_ENDPOINT_LITERALS)}
        value = {"family": "transport-binding", "endpoint": literals.get(p["endpoint"], p["endpoint"]),
                 "purpose": p["purpose"], "transport": p["transport"].lower()}
    else:
        s = p["subject"]
        if p["statement_kind"] == "service-provider":
            scope = {"service": s["service"], "label": s["label"]}
        else:
            scope = without(s, "roles", "peer_controller_epoch", "member_entry_id", "managed_statement_id", "visibility")
        value = {"family": "statement", "statement_kind": p["statement_kind"], "scope": scope}
    return {"kind": value["family"], "actor_id": p["actor_id"], "controller_epoch": p["controller_epoch"],
            "scope_key": digest(value), "seq": p["seq"], "object_id": digest(p)}


def certify(actor: Actor, records: list[J], *, absent: list[J] | None = None, seq: int = 2,
            advance: bool = False, entry_patch: J | None = None, head_patch: J | None = None) -> list[J]:
    """Commit one value per scope. An absence query omits the entry, even when another key is present."""
    entries, values = {}, {}
    for env in records:
        head = fixture_head(env["payload"])
        scope = head["scope_key"]
        assert scope not in entries
        leaf = {**actor.common, "salt": h("leaf-" + digest(env)), "record_family": head["kind"],
                "record_object_id": head["object_id"], "record_content_addr": digest(env),
                "seq": head["seq"], "scope_key": scope, **(entry_patch or {})}
        entries[scope] = leaf
        values["cert:" + scope] = tag_hash("seallink-cert-entry/2", encoded(leaf))
    root = sl.smt_root(values)
    directory = {"type": "seallink-set-head/2", **actor.common, "set_kind": "certs", "seq": seq, "merkle_root": root,
                 **(head_patch or {})}
    sets = {}
    if actor.pin:
        if advance:
            actor.previous_pins.append(actor.pin)
        sets = actor.proofs["manifests"][actor.pin["h"]]["payload"]["sets"]
    actor.pin = actor.manifest(seq=seq, sets={**sets, "certs": {"root_sha256": digest(directory), "seq": seq}})
    result = []
    for env in records + (absent or []):
        scope = fixture_head(env["payload"])["scope_key"]
        path = sl.smt_prove(values, "cert:" + scope)
        item = {"head": directory, "proof": path}
        if scope in entries:
            item["entry"] = entries[scope]
        result.append(item)
    return result


def selected(f: Fixture, env: J, *, seq: int = 2, **options: Any) -> J:
    other = copy.deepcopy(f)
    cert = certify(other.member, [env], seq=seq, **options)[0]
    return bound(other.view(), env=env, cert_proof=cert)


def selection(data: J, code: str = "", write: bool = False, status: str = "current", **options: Any) -> J:
    op = "transport" if "transport" in data["env"]["payload"] else "statement"
    details = {"selection_status": status} if status else {}
    if status:
        details["scope_key"] = fixture_head(data["env"]["payload"])["scope_key"]
    return step(op, data, code, "statement-head" if write else "", details=details, **options)


def directory_cases(c: Corpus, f: Fixture) -> None:
    # Both clients can evaluate the signed old snapshot. Only the current
    # head at 6 advances, regardless of a valid signature on a higher 7.
    owner = copy.deepcopy(f)
    old, current, future = [f.statement(seq=i) for i in (5, 6, 7)]
    certify(owner.member, [old], seq=5)
    unrelated = f.statement(subject={"relation": "contact", "peer_actor_id": f.issuer.actor, "peer_controller_epoch": 1})
    cert, other = certify(owner.member, [current, unrelated], seq=6, advance=True)
    v = owner.view()
    present = bound(v, env=current, cert_proof=cert)
    live = selection(present, write=True)
    repeat = selection(present)
    historical = selection(bound(v, env=old), status="signed_only", at_height=100)
    signed = selection({**present, "env": old}, status="signed_only", eval_height=101)
    unknown = selection({**present, "env": future}, MISMATCH, status="not_selected")
    c.add("A-directory-fresh", historical, signed, live, unknown, repeat)
    c.add("A-directory-populated", live, step("restart"), historical, signed, repeat, unknown, repeat)
    c.add("A-directory-selected", selection(present, write=True, require_current_cert=True))
    c.add("A-directory-not-selected", live, unknown)
    c.add("A-directory-idempotent", live, repeat)
    c.add("A-directory-missing-proof", step("statement", bound(v, env=current), "MANIFEST_UNAVAILABLE", require_current_cert=True))
    c.add("A-directory-missing-pin", step("statement", bound(f.view(), env=current, cert_proof=cert), "MANIFEST_UNAVAILABLE"))
    c.add("A-wrong-scope", selection({**present, "cert_proof": other}, MISMATCH, status="not_selected"))
    removed = copy.deepcopy(owner)
    absent = certify(removed.member, [unrelated], absent=[current], seq=7, advance=True)[1]
    no = bound(removed.view(), env=current, cert_proof=absent)
    c.add("A-absence-empty", selection(no, MISMATCH, status="not_selected"))
    c.add("A-absence-prior", live, step("restart"), selection(no, MISMATCH, status="removed"))
    c.add("A-absence-signed-only", historical, selection(no, MISMATCH, status="not_selected"))
    c.add("A-absence-with-entry", live, selection({**no, "cert_proof": {**absent, "entry": cert["entry"]}},
                                                 MISMATCH, status="not_selected", invalid_request=True))
    for label, patch in (("wrong-root", {"root": h("another")}), ("bitmap", {"bitmap_hex": "0" * 64}),
                         ("key", {"key_str": "log:" + h("log")}), ("no-siblings", {"siblings": []}),
                         ("spoof", {"siblings": [h("fake")]}), ("bad-value", {"value": h("different")})):
        modified = {**cert, "proof": {**cert["proof"], **patch}}
        c.add("A-cert-" + label, selection({**present, "cert_proof": modified}, MISMATCH, status="not_selected",
                                         invalid_request=label == "key"))
    for label, bad in (("missing-entry", without(cert, "entry")),
                       ("missing-value", {**cert, "proof": without(cert["proof"], "value")}),
                       ("salt", {**cert, "entry": {**cert["entry"], "salt": h("other")}}),
                       ("stale-head", {**cert, "head": {**cert["head"], "seq": 1}}),
                       ("wrong-kind", {**cert, "head": {**cert["head"], "set_kind": "members"}})):
        c.add("A-cert-" + label, selection({**present, "cert_proof": bad}, MISMATCH, status="not_selected",
                                         invalid_request=label in ("missing-entry", "missing-value", "wrong-kind")))
    for key, val in (("actor_id", h("other")), ("record_object_id", h("unrelated")), ("record_content_addr", digest(current["payload"])),
                     ("seq", 5), ("scope_key", h("scope")), ("record_family", "transport-binding")):
        invalid = selected(f, current, seq=6, entry_patch={key: val})
        c.add("A-leaf-" + key.replace("_", "-"), selection(invalid, MISMATCH, status="not_selected"))
    c.add("A-directory-owner", selection(selected(f, current, head_patch={"actor_id": h("other")}),
                                          MISMATCH, status="not_selected"))


def role_cases(c: Corpus, f: Fixture) -> None:
    forms = {
        "identity": {},
        "unilateral": {"subject": without(f.subject, "member_entry_id", "roles")},
        "contact": {"subject": {"relation": "contact", "peer_actor_id": f.org.actor, "peer_controller_epoch": 1}},
        "config": {"statement_kind": "config-section", "subject": {"host_id": "a", "section": "tls"}, "body_sha256": h("cfg")},
        "public": {"statement_kind": "profile-section", "subject": {"section_kind": "example.org/payment", "visibility": "public"},
                   "body_sha256": h("team"), "locators": ["https://example.org/team"]},
        "private": {"statement_kind": "profile-section", "subject": {"section_kind": "example.org/team", "visibility": "private"},
                    "body_sha256": h("secret")},
    }
    view = f.view()
    for name, data in forms.items():
        opts = {"local_host_id": "a"} if name == "config" else {}
        env = f.statement(**data)
        current = selected(f, env)
        first = selection(current, write=True, **opts)
        c.add("B-" + name, first, selection(current, **opts))
        conflict = selected(f, f.statement(**data, not_after=121), seq=3)
        c.add("B-" + name + "-equivocation", first, step("statement", conflict, ROLLBACK, **opts))
        higher = selected(f, f.statement(**data, seq=2), seq=3)
        lower = selected(f, env, seq=4)
        c.add("B-" + name + "-rollback", first, selection(higher, write=True, **opts), step("statement", lower, ROLLBACK, **opts))
    config = selected(f, f.statement(**forms["config"]))
    for label, options in (("foreign", {"is_foreign_service": True, "local_host_id": "a"}),
                           ("different", {"local_host_id": "elsewhere"}), ("unspecified", {})):
        c.add("B-config-" + label, step("statement", config, "DEVICE_UNAUTHORIZED", **options))

    def statement(data: J, code: str = "", **opts: Any) -> J:
        return step("statement", bound(view, env=f.statement(**data)), code, **opts)

    c.add("B-member-only", statement({"subject": {**f.subject, "relation": "same-controller"}}, "WIRE_MEMBER", invalid_request=True))
    c.add("B-direction-only", statement({"subject": {**f.subject, "direction_role": "manager"}}, "WIRE_MEMBER", invalid_request=True))
    c.add("B-private-locator", statement({**forms["private"], "locators": forms["public"]["locators"]}, "WIRE_MEMBER", invalid_request=True))
    c.add("B-forbidden-locator", statement({**forms["public"], "locators": ["file://example.org/forbidden"]}, "WIRE_STRING"))
    c.add("B-unsorted", statement({"subject": {**f.subject, "roles": ["z", "a"]}}, "WIRE_CONSTRAINT"))
    for i, (start, end, result) in enumerate(((100, 100, "WIRE_INTEGER"), (111, 109, "WIRE_INTEGER"),
                                              (100, 110, "CRED_WINDOW_CLOSED"), (111, 118, "CRED_WINDOW_CLOSED"),
                                              (110, 111, ""))):
        c.add(f"B-statement-window-{i}", statement({"not_before": start, "not_after": end}, result))
    c.add("B-historical", statement({"not_after": 109}, eval_height=108, details={"selection_status": "signed_only"}))
    c.add("B-disabled-statement", statement({}, cv.UNSUPPORTED, disabled=True))
    c.add("B-legacy-snapshot", statement({}, "CHAIN_MISMATCH", legacy_pin=True, omit_journal=True))
    c.add("B-signed-jcs", statement({}, raw=True, omit_journal=True, details={"selection_status": "signed_only"}))
    c.add("B-role-default", step("role", bound(view, env=f.statement()), "WIRE_TYPE", role="manifest"))
    c.add("B-role-wrong", step("role", bound(view, env=f.statement()), "WIRE_TYPE",
                               role="grant", expected_type="seallink-statement/2"))
    c.add("B-role-missing", step("role", bound(view, env=f.statement()), "WIRE_TYPE",
                                 role="manifest", expected_type="seallink-invocation/2"))
    free = copy.deepcopy(f)
    free.member.pin = None
    c.add("B-no-manifest-needed", selection(bound(free.view(), env=f.statement()), status="signed_only"))
    c.add("B-no-active-head", step("statement", bound(free.view(), env=f.statement()), "MANIFEST_UNAVAILABLE",
                                  require_current_cert=True))
    for role in ("manifest", "grant"):
        broken = copy.deepcopy(f)
        broken.member.standalone(broken.member.brk(role), 108)
        for op, obj in (("statement", f.statement()), ("transport", f.transport("https-tls-spki", "sha256-spki", h("spki")))):
            code = BROKEN if role == "manifest" else ""
            c.add(f"B-{op}-break-{role}", step(op, bound(broken.view(), env=obj), code))
    c.add("B-member-ended", step("statement", bound(f.view(recipient="end"), env=f.statement()), ENDED))


def relationship_cases(c: Corpus, f: Fixture) -> None:
    # Two independent manager scopes under a single active subject root.
    # The reverse acceptance pins exactly one of those two payload IDs.
    subject = copy.deepcopy(f)
    managers = (subject.org, subject.issuer)
    statements = [subject.statement(subject={"relation": "managed-by", "direction_role": "subject", "peer_actor_id": m.actor,
                  "peer_controller_epoch": 1, "roles": ["editor", "reader"]}, seal=seal("statement")) for m in managers]
    proofs = certify(subject.member, statements)
    accepts = []
    for m, subj in zip(managers, statements):
        env = m.role("statement", signer="manifest", statement_kind="identity-link", seq=1, not_before=100, not_after=120,
                     subject={"relation": "managed-by", "direction_role": "manager", "peer_actor_id": subject.member.actor,
                              "peer_controller_epoch": 1, "managed_statement_id": digest(subj["payload"]),
                              "roles": ["editor", "writer"]}, seal=seal("members"))
        accepts.append((env, certify(m, [env])[0]))

    def pair(model: Fixture, which: int = 0, **view_opts: str) -> J:
        view = model.view(**view_opts)
        binding = view["presentation"][("organization", "issuer")[which]]
        env, cert = accepts[which]
        return bound(view, env=statements[which], cert_proof=proofs[which],
                     manager={**binding, "statement": env, "cert_proof": cert})

    good, second = pair(subject), pair(subject, 1)
    details = {"bilateral_roles": ["editor"], "selection_status": "current"}
    first = step("statement", good, write="statement-head", writes=2, details=details)
    c.add("B-managed-two", first, step("statement", second, write="statement-head", writes=2, details=details),
          step("restart"), step("statement", good, details=details))
    c.add("B-managed-missing-subject", step("statement", without(good, "cert_proof"), "MANIFEST_UNAVAILABLE"))
    c.add("B-managed-missing-manager", step("statement", {**good, "manager": without(good["manager"], "cert_proof")},
                                           "MANIFEST_UNAVAILABLE"))
    c.add("B-managed-reverse", step("statement", {**good, "manager": second["manager"]}, AFF_INVALID))
    c.add("B-managed-confused", step("statement", {**good, "manager": {**good["manager"], "statement": statements[0]}},
                                     cv.INVALID))
    c.add("B-managed-incomplete", step("statement", {**good, "manager": {}}, "WIRE_MEMBER", invalid_request=True))
    c.add("B-managed-unknown", step("statement", {**good, "manager": {**good["manager"], "extra": 1}}, "WIRE_MEMBER", invalid_request=True))
    bad = copy.deepcopy(subject)
    payload = accepts[0][0]["payload"]
    wrong = bad.org.sign("manifest", {**payload, "subject": {**payload["subject"], "managed_statement_id": h("unrelated")}})
    cert = certify(bad.org, [wrong])[0]
    v = pair(bad)
    v["manager"].update(statement=wrong, cert_proof=cert)
    c.add("B-managed-unbound", step("statement", v, AFF_INVALID))
    for name, field in (("subject", "recipient"), ("manager", "organization")):
        c.add("B-managed-" + name + "-epoch", step("statement", pair(subject, **{field: "bump"}), cv.INVALID))
        c.add("B-managed-" + name + "-end", step("statement", pair(subject, **{field: "end"}), ENDED))
        v = pair(subject)
        spend(v["chain"], "statement" if field == "recipient" else "members")
        c.add("B-managed-" + name + "-seal", step("statement", v, SPENT))
    gone = copy.deepcopy(subject)
    absence = certify(gone.member, [statements[1]], absent=[statements[0]], seq=3, advance=True)[1]
    c.add("B-managed-removed", first, step("statement", {**pair(gone), "cert_proof": absence}, MISMATCH,
                                                details={"selection_status": "removed"}))
    c.add("B-managed-chain-past", step("statement", good, "MANIFEST_UNAVAILABLE", at_height=101))
    link = statements[0]["payload"]["subject"]
    for name, invalid in (("direction", without(link, "direction_role")), ("manager-id", {**link, "direction_role": "manager"}),
                          ("subject-id", {**link, "managed_statement_id": h("spurious")})):
        c.add("B-managed-shape-" + name, step("wire", {"env": f.statement(subject=invalid)}, "WIRE_MEMBER"))


def disclosure_cases(c: Corpus, f: Fixture) -> None:
    # The opening salt is independent of the public directory leaf salt.
    body, salt = encoded({"display_name": "reader"}), h("opening")
    private = {"section_kind": "example.org/details", "visibility": "private"}
    fields = {"statement_kind": "profile-section", "subject": private,
              "body_sha256": tag_hash("seallink-clause/1", bytes.fromhex(salt) + body)}
    env = f.statement(**fields)
    base = {"body_hex": body.hex(), "body_salt_hex": salt}
    signed = {**bound(f.view(), env=env), **base}
    current = {**selected(f, env), **base}
    c.add("B-private-opening", step("disclosure", signed, omit_journal=True, details={"selection_status": "signed_only"}))
    c.add("B-private-current", step("disclosure", current, write="statement-head", raw=True, details={"selection_status": "current"}))
    for key, value, error in (("body_hex", encoded({"other": "body"}).hex(), "WIRE_VALUE"),
                              ("body_salt_hex", h("different"), "WIRE_VALUE"), ("body_salt_hex", "abcd", "WIRE_MEMBER")):
        c.add("B-private-" + key.replace("_", "-") + "-" + error, step("disclosure", {**current, key: value}, error,
                                                                      invalid_request=error == "WIRE_MEMBER"))
    for label, meta in (("implicit", without(private, "visibility")), ("public", {**private, "visibility": "public"})):
        public = f.statement(**{**fields, "subject": meta})
        c.add("B-no-opening-" + label, step("disclosure", {**signed, "env": public}, "WIRE_VALUE"))
    reused = selected(f, env, entry_patch={"salt": salt})
    c.add("B-private-reused-salt", step("disclosure", {**reused, **base}, "WIRE_VALUE"))
    c.add("B-private-disabled", step("disclosure", current, cv.UNSUPPORTED, disabled=True))
    c.add("B-private-text", step("disclosure", signed, "WIRE_VALUE", text_body=True, invalid_request=True))
    c.add("B-private-nonhex", step("disclosure", {**signed, "body_salt_hex": 1}, "WIRE_MEMBER", invalid_request=True))



def transport_keys() -> dict[str, str]:
    # A valid public pin may contain 0xff throughout rho. Only the first
    # 1,152 bytes hold coefficients, in low and high 12-bit lanes.
    kem = (3328 + (3328 << 12)).to_bytes(3, "little") * 384 + b"\xff" * 32
    x = (9).to_bytes(32, "little")
    ed = sl.ed25519_pubkey(bytes.fromhex(h("ed")))
    p256 = sl.p256_compressed_pubkey(sl.deterministic_p256_privkey("pin"))
    ml = device(ML, "pin")["pk"]
    ssh = wire.unb64(device("ml-dsa-44", "ssh")["pk"]) + bytes.fromhex(ed)
    return {"ml-kem-768": wire.b64(kem), "x25519+ml-kem-768": wire.b64(x + kem),
            ML: ml, SLH: device(SLH, "pin")["pk"], "p256+ml-dsa-65": wire.b64(bytes.fromhex(p256) + wire.unb64(ml)),
            "ssh-mldsa44-ed25519": wire.b64(ssh), "sha256-spki": h("spki"), "sha256-fingerprint": h("fp"),
            "x25519": x.hex(), "ed25519": ed, "p256": p256, "bip340": l1_key("nostr")[2:]}


def transport_cases(c: Corpus, f: Fixture) -> None:
    view = f.view()
    pins = transport_keys()
    kem, hybrid = "ml-kem-768", "x25519+ml-kem-768"
    pq = {ML, SLH, "p256+ml-dsa-65"}
    both = pq | {kem, hybrid}
    combos = {"https-tls-spki": {"sha256-spki"}, "nostr": {"bip340"}, "ssh": {"ssh-mldsa44-ed25519", "ed25519", "p256"},
              "age": {kem, hybrid, "x25519"}, "mls": both | {"ed25519", "p256"}, "matrix": both | {"ed25519"},
              "signal": both | {"x25519", "ed25519"},
              "xmpp": both | {"sha256-spki", "ed25519", "x25519", "sha256-fingerprint"},
              "email": both | {"ed25519", "p256", "sha256-fingerprint"},
              "openpgp": both | {"ed25519", "p256", "sha256-fingerprint"},
              "telegram": pq | {"ed25519", "sha256-fingerprint"}, "example.org/relay": set(pins)}
    # All 144 pairs are independently selected from the ratified table,
    # including the custom transport, without deriving expectations from the schema.
    for index, (transport, allowed) in enumerate(combos.items()):
        for j, (alg, key) in enumerate(pins.items()):
            data = bound(view, env=f.transport(transport, alg, key))
            code, write = ("", "") if alg in allowed else ("WIRE_MEMBER", "")
            c.add(f"B-pair-{index:02}-{j:02}", step("transport", data, code, write, invalid_request=bool(code)))

    def call(data: str, code: str = "", write: str = "", alg: str = kem, **edits: Any) -> J:
        return step("transport", bound(view, env=f.transport("age", alg, data, **edits)), code, write)

    for alg in (kem, hybrid):
        pin = pins[alg]
        raw = wire.unb64(pin)
        assert (len(raw), len(pin)) == ((1184, 1579) if alg == kem else (1216, 1622))
        prefix = "B-pure-" if alg == kem else "B-hybrid-"
        c.add(prefix + "padded", call(pin + "=", "WIRE_KEY", alg=alg))
        c.add(prefix + "truncated", call(pin[:-1], "WIRE_KEY", alg=alg))
        for i, bad in enumerate((3329, 4095, 3329 << 12, 4095 << 12)):
            # The last coefficient pair proves that the complete region is checked.
            changed = raw[:-35] + bad.to_bytes(3, "little") + raw[-32:]
            c.add(prefix + f"coefficient-{i}", call(wire.b64(changed), "WIRE_KEY", alg=alg))
        for kind, env in (("policy", f.grant()), ("device", f.invoke(f.grant()))):
            invalid = {**env, "policy": {**env["policy"], "alg": alg}}
            c.add(prefix + "signing-" + kind, step("wire", {"env": invalid}, "WIRE_MEMBER"))
    for i, u in enumerate([*sorted(sl._X25519_LOW_ORDER_U), 2**255 - 19, 2**255 + 9]):
        pin = wire.b64(u.to_bytes(32, "little") + wire.unb64(pins[kem]))
        c.add(f"B-low-or-noncanonical-{i}", call(pin, "WIRE_KEY", alg=hybrid))
    for alg in ("ed25519", "sha256-spki", ML, "p256+ml-dsa-65", "ssh-mldsa44-ed25519"):
        env = f.transport("example.org/relay", alg, "AA")
        c.add("B-malformed-" + alg.replace("+", "-"), step("transport", bound(view, env=env), "WIRE_KEY"))
    c.add("B-helper-unknown", step("kem", {"key": {"alg": "ml-dsa-65", "pk": pins[ML]}}, "WIRE_KEY"))
    c.add("B-helper-invalid-type", step("kem", {"key": {"alg": kem, "pk": 0}}, "WIRE_KEY"))
    pk = pins[kem]
    c.add("B-transport-equal-heights", call(pk, "WIRE_INTEGER", not_before=100, not_after=100))
    c.add("B-transport-expired", call(pk, "CRED_WINDOW_CLOSED", not_after=110))
    c.add("B-transport-early", call(pk, "CRED_WINDOW_CLOSED", not_before=111))
    env = f.transport("age", kem, pk)
    good = selected(f, env)
    first = selection(good, write=True)
    c.add("B-transport-same", first, selection(good))
    c.add("B-transport-rollback", selection(selected(f, f.transport("age", kem, pk, seq=2)), write=True),
          step("transport", selected(f, env, seq=3), ROLLBACK))
    c.add("B-transport-conflicting", first, step("transport", selected(f, f.transport("age", kem, pk, not_after=130), seq=3), ROLLBACK))
    for alg, value in pins.items():
        active = f.transport("example.org/relay", alg, value)
        c.add("B-selected-" + alg.replace("+", "-"), selection(selected(f, active), write=True))
        wrong = "signing" if active["payload"]["purpose"] != "signing" else "kem"
        c.add("B-purpose-" + alg.replace("+", "-"), step("wire", {"env": f.transport("example.org/relay", alg, value,
                                                                                        purpose=wrong)}, "WIRE_MEMBER"))
    c.add("B-no-purpose", step("wire", {"env": {**env, "payload": without(env["payload"], "purpose")}}, "WIRE_MEMBER"))
    c.add("B-disabled-transport", step("transport", good, cv.UNSUPPORTED, disabled=True))
    maximum = f.transport("example.org/relay", hybrid, pins[hybrid], endpoint="a" * 512)
    c.add("B-max-endpoint", selection(selected(f, maximum), write=True))
    # Signing and KEM pins at the same endpoint rotate independently.
    actor = copy.deepcopy(f)
    seqs = [(1, 1), (1, 2), (2, 2)]
    steps = []
    for i, (a, b) in enumerate(seqs):
        signing = f.transport("mls", ML, pins[ML], seq=a)
        key = f.transport("mls", kem, pk, seq=b)
        s_proof, k_proof = certify(actor.member, [signing, key], seq=2 + i, advance=i != 0)
        snap = actor.view()
        steps.extend((selection(bound(snap, env=signing, cert_proof=s_proof), write=i != 1),
                      selection(bound(snap, env=key, cert_proof=k_proof), write=i != 2)))
    c.add("B-mls-coexistence", *steps)
    uri = f.transport("mls", kem, pk, endpoint="https://chat.example/primary")
    alias = f.transport("mls", kem, pk, endpoint="HTTPS://CHAT.Example:443/%70rimary")
    c.add("B-canonical-endpoint", selection(selected(f, uri), write=True),
          step("transport", selected(f, alias, seq=3), ROLLBACK))


def size_cases(c: Corpus, f: Fixture) -> None:
    # Freeze the PR 2 main-only network and bare outpoint. Only the new
    # affiliation_ref distinguishes the old and new readers' inputs.
    # Reproduce the actual signed B-ml-dsa-65-grant from the pinned suite.
    import seallink_pqc as pq
    pk, sk = pq.keygen(ML, *wire.fixture_seeds(ML, "policy-a"))
    caller_pk, _ = pq.keygen(ML, *wire.fixture_seeds(ML, "caller-device"))
    policy = {"alg": ML, "m": 1, "pks": [wire.b64(pk)]}
    old = dict(wire._payloads(policy, policy, ML))["grant"]
    old["recipient"]["policy_sha256"] = digest({"alg": ML, "pk": wire.b64(caller_pk)})
    legacy = sl.sign_v2_envelope(old, policy, {0: sk})
    assert digest(legacy) == "0500faaf9a47b36eb55aa73d7d8811a578a761506c447074bc027b4d84f38af1"
    evolved = sl.sign_v2_envelope({**old, "affiliation_ref": f.aff}, policy, {0: sk})
    c.add("C-reader-before", step("older-reader", {"payload": legacy["payload"], "baseline": legacy}))
    c.add("C-reader-closed", step("older-reader", {"payload": evolved["payload"]}, "WIRE_MEMBER"))
    c.add("C-reader-new", step("wire", {"env": evolved}))
    registration = cv.Scenario(ML)
    manifest = registration.role("manifest")
    assert digest(manifest) == "94bd9e35a8bdd5313255276999bbda7c8a0c79335e132148f238c962d1864b4b"
    extra_pin = {"root_sha256": h("directory"), "seq": 1}
    changed = {**manifest["payload"], "sets": {**manifest["payload"]["sets"], "certs": extra_pin}}
    c.add("C-manifest-reader-before", step("older-reader", {"payload": manifest["payload"], "baseline": manifest}, reader="manifest"))
    c.add("C-manifest-reader-closed", step("older-reader", {"payload": changed}, "WIRE_MEMBER", reader="manifest"))
    c.add("C-manifest-reader-new", step("wire", {"env": registration.sign("manifest", changed)}))
    base = f.grant(affiliated=True)["payload"]

    def pad(payload: J, target: int) -> J:
        extra = target - len(encoded({**payload, "terms_text": ""}))
        assert extra > 0
        return {**payload, "terms_text": "x" * extra}

    # Independently measure the source bytes, signer field and complete signed envelope.
    for size in (196608, 196609):
        payload = pad(base, size)
        env = f.issuer.sign("grant", payload)
        chars = 262144 if size == 196608 else 262148
        code = "" if size == 196608 else "WIRE_SIZE"
        c.add(f"C-payload-{size}", step("wire", {"env": env}, code, payload_size=size))
        text = base64.b64encode(encoded(payload)).decode("ascii")
        c.add(f"C-signer-field-{chars}", step("signer", {"encoded": text, "payload": payload}, code, chars=chars))
    for i, bad in enumerate((1, "A!B=", "Zh==")):
        c.add(f"C-signer-encoding-{i}", step("signer", {"encoded": bad}, "WIRE_VALUE"))
    keys = [cv.key(ML, "4a-threshold-" + str(i)) for i in range(10)]
    policy = {"alg": ML, "m": len(keys), "pks": [pk["pks"][0] for pk, _ in keys]}
    signers = {i: sk for i, (_, sk) in enumerate(keys)}
    payload = {**base, "role_policy_sha256": digest(policy)}
    template = sl.sign_v2_envelope(payload, policy, signers)
    overhead = len(encoded(template)) - len(encoded(payload))
    for size in (262144, 262145):
        p = pad(payload, size - overhead)
        assert len(encoded(p)) <= 196608
        env = sl.sign_v2_envelope(p, policy, signers)
        c.add(f"C-envelope-{size}", step("wire", {"env": env}, "" if size == 262144 else "WIRE_SIZE", size=size))
    outpoint = {"txid": h("legacy"), "vout": 0}
    for name, end, code in (("open", 112, "GRANT_SEAL_REQUIRED"), ("equal", 100, "GRANT_WINDOW_CLOSED")):
        old = f.grant(revocation=outpoint, not_after_height=end)
        c.add("C-outpoint-" + name + "-wire", step("wire", {"env": old}))
        c.add("C-outpoint-" + name + "-live", reserve(request(f, old), code))


def bilateral_cases(c: Corpus, f: Fixture) -> None:
    for auth in (False, True):
        label = "auth-set" if auth else "direct"
        data = request(f, f.grant(affiliated=True, auth=auth))
        c.add(f"D-{f.alg}-{label}", reserve(data), settle(f.receipt(data["invocation"])))
    if f.alg == SLH:
        return
    grant = f.grant(affiliated=True)
    common = request(f, grant)
    retry = reserve(common, CLOSED)
    # Each missing component is retryable. Neither missing bytes nor an
    # internally inconsistent but well-signed alternative proves revocation.
    for k in ("organization", "member_entry_proof", "recipient", "reciprocal_statement"):
        data = copy.deepcopy(common)
        del data["presentation"][k]
        c.add("D-missing-" + k.replace("_", "-"), reserve(data, AFF_MISSING), reserve(common))
    for k in ("organization", "recipient"):
        bad = copy.deepcopy(common)
        bad["presentation"][k]["proof_bundle"]["manifests"] = {}
        c.add("D-missing-manifest-" + k, reserve(bad, AFF_MISSING))
    for key, wrong in (("member_entry_id", h("entry")), ("reciprocal_statement_id", digest(f.reciprocal)),
                       ("org_actor_id", f.member.actor), ("org_controller_epoch", 2),
                       ("required_roles", ["admin"]), ("member_entry_id", f.members["proof"]["leaf_digest"])):
        name = "tagged" if wrong == f.members["proof"]["leaf_digest"] else key.replace("_", "-")
        bad = request(f, f.grant(affiliation_ref={**f.aff, key: wrong}))
        c.add("D-invalid-" + name, reserve(bad, AFF_INVALID))
    unsorted = f.grant(affiliation_ref={**f.aff, "required_roles": ["reader", "editor"]})
    c.add("D-unsorted", step("wire", {"env": unsorted}, "WIRE_CONSTRAINT"))
    for key in ("min_verified_height", "registration"):
        bad = f.grant(affiliation_ref={**f.aff, key: 1})
        c.add("D-closed-" + key.replace("_", "-"), step("wire", {"env": bad}, "WIRE_MEMBER"))
    for label, subject in (("entry", {"member_entry_id": h("another")}), ("peer", {"peer_actor_id": h("foreign")}),
                           ("epoch", {"peer_controller_epoch": 2}), ("roles", {"roles": ["reader"]})):
        statement = f.statement(subject={**f.subject, **subject})
        g = f.grant(affiliation_ref={**f.aff, "reciprocal_statement_id": digest(statement["payload"])})
        # Select the otherwise valid signed alternative. The bilateral check
        # alone must catch a wrong fact even under a genuine current root.
        alternate = copy.deepcopy(f)
        alternate.reciprocal = statement
        data = request(alternate, g)
        c.add("D-spliced-" + label, reserve(data, AFF_INVALID))
    for field, val in (("member_actor_id", h("other")), ("member_controller_epoch", 2), ("roles", ["reader"])):
        other = copy.deepcopy(f)
        other.members = proof(f.org.common, "members", {**f.members["entry"], field: val})
        other.org.anchor(other.members)
        g = f.grant(affiliation_ref={**f.aff, "member_entry_id": digest(other.members["entry"])})
        c.add("D-member-" + field.replace("_", "-"), reserve(request(other, g), AFF_INVALID))
    bad = copy.deepcopy(common)
    bad["presentation"]["member_entry_proof"]["head"]["seq"] = 3
    c.add("D-stale-head", reserve(bad, MISMATCH))
    bad = copy.deepcopy(common)
    bad["presentation"]["member_entry_proof"]["proof"]["steps"][0]["side"] = (
        "L" if f.members["proof"]["steps"][0]["side"] == "R" else "R")
    c.add("D-invalid-path", reserve(bad, AFF_INVALID))
    bad = copy.deepcopy(common)
    bad["presentation"]["reciprocal_statement"] = cv.corrupt(f.reciprocal)
    c.add("D-bad-reciprocal-signature", reserve(bad, "WIRE_SIGNATURE"))
    for part in ("members", "statement", "grant"):
        revoked = copy.deepcopy(common)
        txid = spend(revoked["chain"], part)
        first = reserve(revoked, SPENT, "grant-closure", fields={"evidence_txid": txid, "effective_height": 109,
                        "reason": "grant_seal_spent" if part == "grant" else "affiliation_revoked"})
        c.add("D-spent-" + part, first, retry)
        # A fresh independently confirmed spend wins over an unrelated withheld proof.
        absent = copy.deepcopy(revoked)
        missing = "member_entry_proof" if part == "statement" else "reciprocal_statement"
        del absent["presentation"][missing]
        c.add("D-coincidence-" + part, reserve(absent, SPENT, "grant-closure"))
        c.add("D-durable-" + part, first, step("restart"), reserve(absent, CLOSED))
        c.add("D-reconcile-" + part, reserve(common), first, step("restart"), settle(f.receipt(common["invocation"])), retry)
    # A new enrollment is a distinct pair of IDs under the exact same actors.
    other = copy.deepcopy(f)
    other.members = proof(f.org.common, "members", {**f.members["entry"], "salt": h("fresh")}, seq=2)
    other.org.anchor(other.members)
    other.reciprocal = other.statement(seq=2, subject={**f.subject, "member_entry_id": digest(other.members["entry"])})
    fresh = request(other, grant)
    c.add("D-reenrollment-clean", reserve(fresh, AFF_INVALID))
    revoked = copy.deepcopy(common)
    spend(revoked["chain"], "members")
    c.add("D-reenrollment-closed", reserve(revoked, SPENT, "grant-closure"), step("restart"), reserve(fresh, CLOSED))
    for key in ("issuer", "recipient", "organization"):
        for event in ("bump", "end"):
            changed = request(f, grant, view=f.view(**{key: event}))
            opts = {}
            reason = {"issuer": "issuer_epoch_changed", "organization": "affiliation_revoked",
                      "recipient": "recipient_epoch_changed"}[key]
            if event == "end":
                actor = {"issuer": f.issuer, "organization": f.org, "recipient": f.member}[key]
                update = changed["chain"]["names"][actor.name]["updates"][-1]
                ctrl = copy.deepcopy(actor).record(actor.first, "R", terminated=True)
                opts["provenance"] = [{"closure_kind": "controller_ended", "actor_id": actor.actor, "effective_height": 108,
                                       "txid": update["txid"], "ctrl_id": ctrl}]
                if key != "organization":
                    reason = "subject_ended"
            code = ENDED if event == "end" else CLOSED
            revocation = reserve(changed, code, "grant-closure", fields={"reason": reason, "effective_height": 108}, **opts)
            c.add(f"D-{key}-{event}-first", revocation)
            c.add(f"D-{key}-{event}", revocation, step("restart"), reserve(changed, CLOSED))
            c.add(f"D-pending-{key}-{event}", reserve(common), revocation, settle(f.receipt(common["invocation"])))
            withheld = copy.deepcopy(changed)
            del withheld["presentation"]["reciprocal_statement"]
            c.add(f"D-coincident-{key}-{event}", reserve(withheld, code, "grant-closure", fields={"reason": reason, "effective_height": 108}, **opts))
    broken = copy.deepcopy(f)
    script = broken.issuer.brk("grant")
    txid = broken.issuer.standalone(script, 109)
    data = request(broken, grant)
    item = {"closure_kind": "role_break", **next(iter(broken.issuer.fact(script, txid).values()))}
    stop = reserve(data, BROKEN, "grant-closure", fields={"reason": "issuer_break"}, provenance=[item])
    c.add("D-issuer-break", stop, step("restart"), reserve(common, CLOSED))
    c.add("D-issuer-break-reconcile", reserve(common), stop, settle(f.receipt(common["invocation"])))
    multi = copy.deepcopy(f)
    items = []
    for scope, when in (("release", 105), ("grant", 109), ("cred", 104)):
        frame = multi.issuer.brk(scope)
        tx = multi.issuer.standalone(frame, when)
        items.append({"closure_kind": "role_break", **next(iter(multi.issuer.fact(frame, tx).values()))})
    multi_data = request(multi, grant)
    del multi_data["presentation"]["cert_proof"]
    c.add("D-combined-sorted", reserve(multi_data, BROKEN, "grant-closure", fields={"reason": "issuer_break"},
                                     provenance=sorted(items, key=lambda item: item["role"])),
          step("restart"), reserve(common, CLOSED))
    # A fresh path for the same entry preserves the unspent affiliation.
    refreshed = copy.deepcopy(f)
    other_member = {**f.members["entry"], "salt": h("unrelated-salt"), "member_actor_id": h("unrelated-member")}
    root, paths = sl.build_salted_set_merkle([f.members["entry"], other_member], depth=34,
                                             mask_seed=bytes.fromhex(h("new-mask")))
    head = {**f.members["head"], "seq": 2, "merkle_root": root}
    path = paths[f.members["proof"]["leaf_digest"]]
    assert path != f.members["proof"]
    refreshed.members = {"head": head, "entry": f.members["entry"], "proof": path}
    refreshed.org.previous_pins.append(refreshed.org.pin)
    refreshed.org.pin = refreshed.org.manifest(seq=2, sets={"members": {"seq": 2, "root_sha256": digest(head)}})
    current = request(refreshed, grant)
    c.add("D-refresh-path", reserve(current))
    repeatable = f.grant(affiliated=True, quotas=[{**QUOTA, "max": "2"}])
    original = request(f, repeatable)
    renewed = request(refreshed, repeatable, nonce=h("refreshed-path"))
    assert original["presentation"]["member_entry_proof"]["entry"] == renewed["presentation"]["member_entry_proof"]["entry"]
    c.add("D-refresh-after-restart", reserve(original), step("restart"), reserve(renewed, retained_member=True))
    c.add("D-membership-head-rollback", reserve(renewed), step("restart"), reserve(original, ROLLBACK))
    stale = copy.deepcopy(current)
    stale["presentation"]["member_entry_proof"] = f.members
    c.add("D-refresh-stale", reserve(stale, MISMATCH))
    selected_member = copy.deepcopy(f)
    active_cert = certify(selected_member.member, [f.reciprocal])[0]
    member_data = request(selected_member, grant, view=selected_member.view())
    c.add("D-cert-auto", reserve(member_data, AFF_MISSING))
    required = request(f, grant, view=f.view())
    required["presentation"]["cert_proof"] = active_cert
    c.add("D-cert-missing-pin", reserve(required, AFF_MISSING))
    c.add("D-cert-no-directory", reserve(request(f, grant, view=f.view()), AFF_MISSING))
    absent = copy.deepcopy(f)
    absence = certify(absent.member, [], absent=[absent.reciprocal])[0]
    query = request(f, grant, view=absent.view())
    query["presentation"]["cert_proof"] = absence
    c.add("D-cert-absent", reserve(query, AFF_INVALID), reserve(common))
    other = copy.deepcopy(f)
    replacement = certify(other.member, [other.statement(seq=2, seal=seal("statement"))])[0]
    wrong = request(f, grant, view=other.view())
    wrong["presentation"]["cert_proof"] = replacement
    c.add("D-cert-different-record", reserve(wrong, AFF_INVALID))
    bad_leaf = copy.deepcopy(common)
    bad_leaf["presentation"]["cert_proof"]["entry"]["salt"] = h("foreign-salt")
    c.add("D-cert-altered-leaf", reserve(bad_leaf, AFF_INVALID))
    member_data["presentation"]["cert_proof"] = active_cert
    c.add("D-cert-current", reserve(member_data), step("restart"), settle(f.receipt(member_data["invocation"])))
    stale_cert = copy.deepcopy(member_data)
    stale_cert["presentation"]["cert_proof"]["head"]["seq"] += 1
    c.add("D-cert-stale", reserve(stale_cert, MISMATCH))
    # No spoofed caller or unauthenticated envelope may force a durable write.
    for kind in ("caller", "grant", "invocation"):
        forged = copy.deepcopy(revoked)
        if kind == "caller":
            forged["invocation"] = f.invoke(grant, caller="other")
        else:
            forged[kind] = cv.corrupt(forged[kind])
        c.add("D-preauth-" + kind, reserve(forged, "DEVICE_UNAUTHORIZED" if kind == "caller" else "WIRE_SIGNATURE"),
              reserve(common))
    auth_grant = f.grant(auth=True)
    auth = request(f, auth_grant)
    no_key = copy.deepcopy(auth)
    del no_key["presentation"]["auth_entry_proof"]
    c.add("D-auth-missing", reserve(no_key, "AUTH_KEY_UNPINNED"))
    c.add("D-auth-wrong-key", reserve(request(f, auth_grant, caller="other"), "DEVICE_UNAUTHORIZED"))
    c.add("D-auth-label", reserve(request(f, f.grant(recipient={**auth_grant["payload"]["recipient"], "label": "home"})),
                                  "DEVICE_UNAUTHORIZED"))
    spend(auth["chain"], "auth")
    c.add("D-auth-spent", reserve(auth, SPENT))





def phase_cases(c: Corpus, f: Fixture) -> None:
    # A first settlement is terminal, including UNCERTAIN. Closing a pending
    # request uses its pinned executor, without a fresh grant presentation.
    grant = f.grant()
    data = request(f, grant)
    ip = data["invocation"]
    first = reserve(data)
    receipt = f.receipt(ip)
    signed = settle(receipt)
    c.add("E-reserve", first)
    c.add("E-settle", first, signed)
    c.add("E-restart-idempotent", first, step("restart"), signed, step("restart"), settle(receipt, write=""))
    c.add("E-signed-bytes", reserve(data, raw=True), settle(receipt, raw=True))
    c.add("E-overwrite", first, signed, settle(f.receipt(ip, result_sha256=h("new-result")), REPLAY))
    c.add("E-orphan", settle(receipt, REPLAY))
    c.add("E-wrong-receipt-grant", first, settle(f.receipt(ip, grant_id=h("other")), REPLAY))
    c.add("E-other-executor", first, settle(f.receipt(ip, signer="other"), "GRANT_EXECUTOR_MISMATCH"))
    c.add("E-receipt-bad-sig", first, settle(cv.corrupt(receipt), "WIRE_SIGNATURE"))
    c.add("E-receipt-clock", first, settle(receipt, "CHAIN_CLOCK_ERROR", now_unix=-1, invalid_request=True))
    c.add("E-receipt-clock-regression", first, settle(receipt, "QUOTA_CLOCK_REGRESSION", now_unix=NOW - 1))
    refused = f.receipt(ip, verdict="REFUSE")
    c.add("E-archival-refuse-wire", step("wire", {"env": refused}))
    c.add("E-archival-refuse-live", first, settle(refused, "WIRE_MEMBER"))
    # Strip all three additive fields for a genuinely PR 2-shaped receipt.
    archival = sign_device(ML, "executor", encoded(without(refused["payload"], "grant_id", "settlements")))
    c.add("E-archive-only-wire", step("wire", {"env": archival}))
    c.add("E-archive-only-settle", first, settle(archival, "WIRE_MEMBER"))
    c.add("E-admit-code", step("wire", {"env": f.receipt(ip, refusal_code="QUOTA_EXCEEDED")}, "WIRE_MEMBER"))
    released = {**LINE, "settled": "0", "released": "1"}
    refusal = f.receipt(ip, verdict="REFUSE", refusal_code="INVOKE_ACTION_DENIED", settlements=[released])
    next_request = request(f, grant, nonce=h("next"))
    c.add("E-refused", first, settle(refusal), step("restart"), reserve(next_request))
    uncertain = f.receipt(ip, verdict="UNCERTAIN")
    c.add("E-uncertain", first, settle(uncertain), settle(uncertain, write=""))
    c.add("E-uncertain-release", first, settle(f.receipt(ip, verdict="UNCERTAIN", settlements=[released]), "WIRE_INTEGER"))
    c.add("E-uncertain-final", first, settle(uncertain), step("restart"), signed, settle(receipt, write=""))
    c.add("E-uncertain-admission", first, settle(uncertain), step("restart"), reserve(data, write="", result="UNCERTAIN"))
    c.add("E-uncertain-conflict", first, settle(uncertain),
          settle(f.receipt(ip, verdict="UNCERTAIN", result_sha256=h("second")), REPLAY))
    c.add("E-uncertain-refusal", first, settle(uncertain), step("restart"), settle(refusal), reserve(next_request))
    c.add("E-uncertain-after-final", first, signed, settle(uncertain, REPLAY))
    c.add("E-delayed-final", first, settle(uncertain, now_unix=NOW + 60), step("restart"),
          settle(receipt, fields={"recorded_at": NOW + 60}))
    c.add("E-uncertain-charge", first, settle(uncertain), reserve(next_request, "QUOTA_EXCEEDED"))
    for label, lines in (("unbalanced", [{**LINE, "settled": "0"}]), ("duplicate", [LINE, LINE]), ("missing", []),
                         ("wrong-key", [{**LINE, "resource": "other"}]),
                         ("wrong-amount", [{**LINE, "reserved": "2", "released": "1"}]),
                         ("overflow", [{**LINE, "reserved": "0", "settled": "18446744073709551615", "released": "1"}])):
        code = {"wrong-key": "WIRE_MEMBER", "duplicate": "WIRE_MEMBER", "missing": "WIRE_MEMBER",
                "overflow": "QUOTA_EXCEEDED"}.get(label, "WIRE_INTEGER")
        c.add("E-settlement-" + label, first, settle(f.receipt(ip, settlements=lines), code))
    c.add("E-replay", first, reserve(data, REPLAY))
    c.add("E-replay-nonce", first, reserve(request(f, grant, purpose="different"), REPLAY))
    c.add("E-quota-pending", first, reserve(next_request, "QUOTA_EXCEEDED"))
    c.add("E-quota-settled", first, signed, step("restart"), reserve(next_request, "QUOTA_EXCEEDED"))
    open_quota = f.grant(quotas=[{**QUOTA, "max": "2"}])
    c.add("E-clock-regression", reserve(request(f, open_quota)), reserve(
        request(f, open_quota, view=f.view(now=NOW - 1), nonce=h("another")), "QUOTA_CLOCK_REGRESSION"))
    c.add("E-clock-untrusted", reserve(data, "CHAIN_CLOCK_ERROR", now_unix=NOW - 2))
    c.add("E-clock-matched", reserve(data, now_unix=NOW))
    c.add("E-lost-handle", reserve(data, LOST, omit_journal=True, invalid_request=True))
    c.add("E-cas-fenced", reserve(data, FENCED, witness_patch={"active_write_token": 2}))
    c.add("E-cas-race", first, settle(receipt, FENCED, witness_patch={"pos": 2}))
    c.add("E-disabled-reserve", reserve(data, cv.UNSUPPORTED, disabled=True))
    c.add("E-disabled-settle", first, settle(receipt, cv.UNSUPPORTED, disabled=True))
    c.add("E-auth-break-disabled", reserve(data, cv.UNSUPPORTED, disabled=True, omit_journal=True, invalid_request=True))


def single_cases(c: Corpus, f: Fixture) -> None:
    g = f.grant(single=True)
    data = request(f, g)
    ip = data["invocation"]
    c.add("E-single-unspent", reserve(data, DOWN))
    # Observing the issuer branch creates one durable closure. A mismatched
    # grantee commitment never closes another user's grant.
    for branch, code, label in ((1, SPENT, "issuer"), (0, "", "grantee")):
        good = copy.deepcopy(data)
        txid = spend(good["chain"], "single", branch=branch, addr=digest(ip) if not branch else "")
        good["presentation"]["single_use_spend_txid"] = txid
        if branch:
            c.add("E-single-issuer-close", reserve(good, code, "grant-closure"))
            c.add("E-single-issuer-retry", reserve(good, code, "grant-closure"), step("restart"), reserve(data, CLOSED))
        else:
            accept = reserve(good)
            close = settle(f.receipt(ip), consumed=True)
            c.add("E-single-grantee", accept, close)
            c.add("E-single-pending", accept, reserve(good, REPLAY))
            c.add("E-single-settled", accept, close, step("restart"), reserve(good, REPLAY))
            c.add("E-single-without-hint", reserve({**good, "presentation": without(good["presentation"], "single_use_spend_txid")}))
            c.add("E-single-wrong-hint", reserve({**good, "presentation": {**good["presentation"],
                                                                         "single_use_spend_txid": h("other")}}, DOWN))
        shallow = copy.deepcopy(good)
        c.add("E-single-shallow-" + label, reserve(shallow, SPENT if branch else "CHAIN_DEPTH_INSUFFICIENT",
                                                  "grant-closure" if branch else "", operator_min_depth=3))
        tx = shallow["chain"]["txs"][txid]
        tx.pop("confirmed_height")
        tx.pop("block_hash")
        tx["in_mempool"] = True
        c.add("E-single-unconfirmed-" + label, reserve(shallow, SPENT if branch else "CHAIN_DEPTH_INSUFFICIENT",
                                                      "grant-closure" if branch else ""))
        no_witness = copy.deepcopy(good)
        no_witness["chain"]["txs"][txid]["inputs"][0]["witness"] = []
        c.add("E-single-no-witness-" + label, reserve(no_witness, DOWN))
    for label, addr in (("payload-id", digest(ip["payload"])), ("missing", "")):
        mismatch = copy.deepcopy(data)
        spend(mismatch["chain"], "single", addr=addr)
        c.add("E-single-" + label, reserve(mismatch, SPENT if addr else "CHAIN_FRAME_INVALID"))
    deeper = request(f, f.grant(single=True, min_depth=3))
    spend(deeper["chain"], "single", addr=digest(deeper["invocation"]))
    c.add("E-single-grant-shallow", reserve(deeper, "CHAIN_DEPTH_INSUFFICIENT"))
    exact = request(f, f.grant(single=True, min_depth=2))
    spend(exact["chain"], "single", addr=digest(exact["invocation"]))
    c.add("E-single-exact-depth", reserve(exact))
    new = request(f, g, nonce=h("second"))
    spend(new["chain"], "single", addr=digest(new["invocation"]))
    c.add("E-single-rebound-seal", reserve(exact), reserve(new, REPLAY))


def capability_cases(c: Corpus, f: Fixture) -> None:
    grant = f.grant()
    data = request(f, grant)
    window = {"mode": "window_only"}
    short = request(f, f.grant(revocation=window))
    c.add("E-window-disabled", reserve(short, "GRANT_SEAL_REQUIRED"))
    short["executor_cfg"]["allow_window_only"] = True
    c.add("E-window-12", reserve(short))
    mail = request(f, f.grant(capabilities=[MAIL], revocation=window), **MAIL,
                   arguments=MAIL_ARGS, arguments_sha256=digest(MAIL_ARGS))
    mail["executor_cfg"]["allow_window_only"] = True
    c.add("E-window-seal-required", reserve(mail, "GRANT_SEAL_REQUIRED"))
    long_ago = request(f, f.grant(revocation=window, recent_block=cv.h("block100"), not_before_height=104))
    long_ago["executor_cfg"]["allow_window_only"] = True
    c.add("E-window-recency", reserve(long_ago, "CHAIN_RECENCY_INVALID", recency_k=3))
    c.add("E-window-recency-equal", reserve(long_ago, recency_k=4))
    for n in (0, 13):
        c.add(f"E-window-{n}", step("wire", {"env": f.grant(revocation=window, not_after_height=100 + n)}, "WIRE_INTEGER"))
    # Issuance is inclusive. Expiration, block and UTC ceilings are exclusive.
    for name, params, code in (
        ("missing", {"omit": ("expires_at",)}, "INVOKE_TIME_INVALID"), ("long", {"issued_at": NOW, "expires_at": NOW + 3601}, "INVOKE_TIME_INVALID"),
        ("max", {"issued_at": NOW, "expires_at": NOW + 3600}, ""), ("early", {"issued_at": NOW + 1}, "INVOKE_TIME_INVALID"),
        ("expired", {"expires_at": NOW}, "INVOKE_TIME_INVALID"), ("equal", {"expires_at": NOW - 10}, "WIRE_INTEGER"),
        ("old", {"expires_at": NOW - 11}, "WIRE_INTEGER"), ("executor", {"executor_actor_id": h("other")}, "GRANT_EXECUTOR_MISMATCH"),
        ("executor-implied", {"omit": ("executor_actor_id",)}, ""), ("caller", {"actor_id": h("wrong")}, "DEVICE_UNAUTHORIZED"),
        ("grant", {"grant_id": h("other")}, "INVOKE_ACTION_DENIED"), ("args", {"omit": ("arguments",)}, "INVOKE_CONSTRAINT_FAILED"),
        ("bad-digest", {"arguments_sha256": h("other")}, "WIRE_VALUE"), ("schema", {"arguments": {}, "arguments_sha256": digest({})}, "INVOKE_CONSTRAINT_FAILED"),
        ("unknown", {"action": "example.org/future"}, cv.UNSUPPORTED), ("contract", {"action": "agent/session"}, "GRANT_CONTRACT_REQUIRED"),
        ("target", {"target": "other"}, "GRANT_TARGET_UNAUTHORIZED"), ("scope", {"target": "station:id/station:other"}, "INVOKE_ACTION_DENIED"),
        ("debit", {"requested_debits": [{**INPUT, "amount": "0"}]}, "QUOTA_EXCEEDED"), ("debit-exact", {"requested_debits": [INPUT]}, "")):
        c.add("E-request-" + name, reserve(request(f, grant, **params), code))
    external = request(f, grant, omit=("arguments",))
    external["presentation"]["invocation_arguments"] = ARGUMENTS
    c.add("E-external-args", reserve(external))
    wrong = copy.deepcopy(external)
    wrong["presentation"]["invocation_arguments"]["task_id"] = "tampered"
    c.add("E-external-digest", reserve(wrong, "WIRE_VALUE"))
    for field, code in (("executor", "GRANT_EXECUTOR_MISMATCH"), ("quotas", "QUOTA_EXCEEDED")):
        altered = f.issuer.sign("grant", without(grant["payload"], field))
        c.add("E-omit-" + field, reserve(request(f, altered), code))
    other = copy.deepcopy(data)
    other["executor_cfg"]["executor"]["controller_epoch"] = 2
    c.add("E-pinned-executor", reserve(other, "GRANT_EXECUTOR_MISMATCH"))
    for label, gp, code in (("unix", {"not_after_unix": NOW}, "GRANT_WINDOW_CLOSED"),
                            ("unix-next", {"not_after_unix": NOW + 1}, ""),
                            ("tip", {"not_after_height": 110}, "GRANT_WINDOW_CLOSED"),
                            ("start", {"not_before_height": 110}, ""),
                            ("future", {"not_before_height": 111}, "GRANT_WINDOW_CLOSED"),
                            ("block", {"recent_block": h("other")}, "CHAIN_RECENCY_INVALID"),
                            ("no-action", {"capabilities": [MAIL]}, "INVOKE_ACTION_DENIED"),
                            ("quota-tuple", {"quotas": [QUOTA, QUOTA]}, "WIRE_CONSTRAINT"),
                            ("zero", {"quotas": [{**QUOTA, "max": "0"}]}, "QUOTA_EXCEEDED"),
                            ("unknown-quota", {"quotas": [QUOTA, {**QUOTA, "kind": "example.org/units"}]}, "QUOTA_EXCEEDED")):
        c.add("E-grant-" + label, reserve(request(f, f.grant(**gp)), code))
    for window, bid in (("blocks:5", "blk:110"), ("seconds:60", f"sec:{NOW}")):
        q = {**QUOTA, "window": window}
        c.add("E-bucket-" + window.split(":")[0], reserve(request(f, f.grant(quotas=[q])),
              debits=[{**DEBIT, "window": window, "bucket_id": bid}]))
    # Predicates are keyed by argument name. A missing argument cannot
    # become a wildcard and all supplied predicates must match.
    for label, where, code in (("ok", {"task_id": {"prefix": "de"}, "brief_sha256": {"eq": h("task")},
                                        "max_duration_sec": {"range": ["1", "90"]}}, ""),
                               ("narrow", {"task_id": {"eq": "demo"}, "max_duration_sec": {"range": ["1", "89"]}},
                                "INVOKE_CONSTRAINT_FAILED"),
                               ("forbidden", {"task_id": {"suffix": "o"}}, "INVOKE_CONSTRAINT_FAILED"),
                               ("reversed", {"max_duration_sec": {"range": ["9", "1"]}}, "WIRE_CONSTRAINT"),
                               ("absent", {"artifact_channel": {"eq": "x"}}, "INVOKE_CONSTRAINT_FAILED"),
                               ("array", [{"eq": "demo"}], "WIRE_MEMBER")):
        row = {**grant["payload"]["capabilities"][0], "where": where}
        c.add("E-where-" + label, reserve(request(f, f.grant(capabilities=[row])), code, invalid_request=label == "array"))
    for label, value, code in (("equal", ARGUMENTS, ""), ("different", {**ARGUMENTS, "task_id": "other"}, "WIRE_VALUE")):
        with_both = copy.deepcopy(data)
        with_both["presentation"]["invocation_arguments"] = value
        c.add("E-both-arguments-" + label, reserve(with_both, code))
    mechanical = request(f, f.grant(terms_text="comment", capabilities=[MAIL]), **MAIL,
                         arguments=MAIL_ARGS, arguments_sha256=digest(MAIL_ARGS))
    c.add("E-mechanical-text", reserve(mechanical, "GRANT_TEXT_FORBIDDEN"))
    no_quota = f.issuer.sign("grant", without(f.grant(capabilities=[MAIL])["payload"], "quotas"))
    plain = request(f, no_quota, **MAIL, arguments=MAIL_ARGS, arguments_sha256=digest(MAIL_ARGS))
    c.add("E-no-debits", reserve(plain, debits=[]), settle(f.receipt(plain["invocation"], settlements=[])))
    arg_mail = {**MAIL_ARGS, "folder": "inbox"}
    row = {**MAIL, "where": {"folder": {"eq": "inbox"}}}
    constrained = f.issuer.sign("grant", {**no_quota["payload"], "capabilities": [row]})
    c.add("E-where-mail", reserve(request(f, constrained, **MAIL, arguments=arg_mail,
                                       arguments_sha256=digest(arg_mail)), debits=[]))
    c.add("E-where-mail-case", reserve(request(f, constrained, **MAIL, arguments=MAIL_ARGS,
                                            arguments_sha256=digest(MAIL_ARGS)), "INVOKE_CONSTRAINT_FAILED"))





def witness(entries: list[J], token: int = 1) -> J:
    current = initial_commitment()
    for entry in entries:
        current = step_commitment(current, entry)
    return {**COMMON, "journal_id": JOURNAL_ID, "pos": len(entries), "commitment": current, "active_write_token": token}


def replay(entries: list[J], code: str = "", *, pending: bool = False, token: int = 1, **opts: Any) -> J:
    prior = witness(entries[:-1] if pending else entries, token)
    return step("replay", {"entries": entries, "witness": prior, "witness_after": witness(entries, token)},
                code, token=token, **{"store_commitment": witness(entries)["commitment"], **opts})


def append(kind: str, body: J, code: str = "", *, chain: J | None = None, **opts: Any) -> J:
    inputs = {"body": body}
    if chain is not None:
        inputs["chain"] = chain
    return step("append", inputs, code, "" if code else kind, kind=kind, **opts)


def journal_cases(c: Corpus, f: Fixture) -> None:
    # An independently calculated full chain, including a one-entry WAL
    # tail, verifies both wire domains, exact positions and the witness head.
    head = {"actor_id": f.member.actor, "controller_epoch": 1, "seq": 1, "manifest_content_addr": h("manifest")}
    a = record("manifest-head", head)
    b = record("manifest-head", {**head, "seq": 2}, 2, witness([a])["commitment"])
    c.add("E-journal-init", step("init", {"params": {**COMMON, "journal_id": JOURNAL_ID}}))
    for field, value in (("network", "regtest"), ("journal_id", "invalid"), ("genesis", 123)):
        params = {**COMMON, "journal_id": JOURNAL_ID, field: value}
        c.add("E-init-" + field.replace("_", "-"), step("init", {"params": params}, "WIRE_VALUE"))
    c.add("E-journal-step", step("hash", {"previous": a["prev_commitment"], "entry": a}))
    c.add("E-step-invalid-previous", step("hash", {"previous": "bad", "entry": a}, "WIRE_VALUE"))
    c.add("E-step-legacy", step("hash", {"previous": a["prev_commitment"],
                                         "entry": {**a, "type": "seallink-journal-entry/1"}}, "WIRE_TYPE"))
    c.add("E-live-legacy-kind", append("nonce", {"nonce": h("nonce")}, "WIRE_MEMBER"))
    c.add("E-live-expected-pos", append("manifest-head", head, FENCED, expected_pos=1))
    c.add("E-live-wrong-witness", append("manifest-head", head, LOST, witness_patch={"commitment": h("other")}))
    c.add("E-replay-clean", replay([a, b]), step("restart"))
    c.add("E-replay-pending", replay([a, b], pending=True), step("restart"))
    c.add("E-replay-gap", replay([a, {**b, "pos": 3}], LOST, pending=True))
    c.add("E-replay-link", replay([a, {**b, "prev_commitment": h("not-prev")}], LOST, pending=True))
    c.add("E-replay-id", replay([a, {**b, "journal_id": h("other")}], LOST))
    c.add("E-replay-duplicate", replay([a, {**b, "body": head}], LOST, pending=True))
    # Never truncate a malformed tail and quietly accept a matching earlier witness.
    for key, item in (("position", {**b, "pos": 3}), ("noop", {**b, "body": head})):
        c.add("E-uncommitted-" + key, step("replay", {"entries": [a, item], "witness": witness([a])}, LOST))
    c.add("E-replay-bad-body", replay([a, {**b, "body": {}}], LOST, pending=True))
    c.add("E-replay-v1", replay([{**a, "type": "seallink-journal-entry/1"}], LOST))
    c.add("E-replay-no-scope", replay([a], LOST, omit_scope=True))
    c.add("E-replay-no-witness", step("replay", {"entries": [a]}, LOST))
    c.add("E-replay-no-store-head", step("replay", {"entries": [a], "witness": witness([])}, LOST))
    c.add("E-replay-bad-store", replay([a, b], LOST, pending=True, store_commitment=h("wrong")))
    c.add("E-replay-two-ahead", step("replay", {"entries": [a, b], "witness": witness([])}, LOST,
                                      store_commitment=witness([a, b])["commitment"]))
    c.add("E-replay-other-writer", step("replay", {"entries": [a, b], "witness": witness([a], 2)}, FENCED,
                                         store_commitment=witness([a, b])["commitment"]))
    for key, val in (("pos", -1), ("active_write_token", "1"), ("journal_id", h("other")),
                     ("network", "namecoin:main"), ("genesis", h("wrong")), ("commitment", h("bad-witness"))):
        c.add("E-witness-" + key.replace("_", "-"), step("continuity", code=LOST, witness_patch={key: val}))
    # A stored grant closure is idempotent, and cannot be followed by
    # a new reservation. Even an exact witness hash cannot cure bad semantics.
    gid, iid = h("test-grant"), h("test-invocation")
    close = {"grant_id": gid, "reason": "grant_seal_spent", "effective_height": 100}
    reservation = {"invocation_id": iid, "invocation_content_addr": h("env"), "grant_id": gid, "nonce": h("one"),
                   "caller_actor_id": f.member.actor, "caller_controller_epoch": 1, "executor_actor_id": f.executor["actor_id"],
                   "executor_controller_epoch": 1, "executor_policy_sha256": f.executor["policy_sha256"],
                   "issued_at": NOW, "expires_at": NOW + 3600, "recorded_at": NOW, "debits": [DEBIT]}
    settlement = {"invocation_id": iid, "grant_id": gid, "verdict": "ADMIT", "settlements": [LINE],
                  "receipt_object_id": h("receipt"), "receipt_content_addr": h("signed"),
                  "recorded_at": NOW, "single_use_consumed": False, "terminal": True}
    # Validate line uniqueness and bucket binding without a preceding admission.
    for label, q, marks in (("term", {**DEBIT, "bucket_id": "blk:100"}, []),
                            ("blocks", {**DEBIT, "window": "blocks:1"}, []),
                            ("seconds", {**DEBIT, "window": "seconds:10"}, [{**without(INPUT, "amount"),
                                "grant_id": gid, "window": "seconds:10", "last_sec_bucket": NOW}]),
                            ("clock", {**DEBIT, "window": "seconds:10", "bucket_id": f"sec:{NOW}"}, [])):
        item = {**reservation, "debits": [q], "clock_watermarks": marks}
        c.add("E-line-" + label, step("unsigned", {"obj": record("reservation", item)}, "WIRE_CONSTRAINT"))
    reverse = [{**DEBIT, "scope": "capability"}, DEBIT]
    c.add("E-debit-order", append("reservation", {**reservation, "debits": reverse}, "WIRE_CONSTRAINT"))
    dup = record("settlement", {**settlement, "settlements": [LINE, LINE]})
    c.add("E-line-duplicate", step("unsigned", {"obj": dup}, "WIRE_MEMBER"))
    r = append("reservation", reservation)
    g = append("grant-closure", close)
    s = append("settlement", settlement)
    c.add("E-journal-confirm", r, s, step("restart"))
    c.add("E-journal-early-boundary", append("recovery", {
        "fenced_at": NOW - 7201, "prev_write_token": 0, "new_write_token": 1, "boundary_height": 110,
        "boundary_header_time": NOW, "block_hash": cv.h("block110")}, chain={
            **f.view(now=NOW + 15)["chain"], "block_times": {"110": NOW}}),
          append("reservation", reservation, REPLAY))
    c.add("E-journal-close", g, step("append", {"body": close}, kind="grant-closure"), append("reservation", reservation, CLOSED))
    c.add("E-journal-reconcile", r, g, s)
    c.add("E-journal-orphan", append("settlement", settlement, REPLAY))
    c.add("E-replay-orphan", replay([record("settlement", settlement)], LOST, pending=True))
    c.add("E-journal-repeat", r, append("reservation", reservation, REPLAY))
    c.add("E-journal-nonce-reuse", r, append("reservation", {**reservation, "invocation_id": h("two")}, REPLAY))
    hold = {**settlement, "terminal": False, "verdict": "UNCERTAIN"}
    c.add("E-journal-repeat-uncertain", r, append("settlement", hold), append("settlement", hold, REPLAY))
    c.add("E-journal-terminal-mismatch", r, append("settlement", {**hold, "terminal": True}, "WIRE_MEMBER"))
    c.add("E-journal-wrong-grant", r, append("settlement", {**settlement, "grant_id": h("other")}, REPLAY))
    c.add("E-journal-use-mismatch", r, append("settlement", {**settlement, "single_use_consumed": True}, "WIRE_MEMBER"))
    single = {**reservation, "single_use_seal": without(seal("single"), "script_policy"), "single_use_txid": h("tx")}
    c.add("E-journal-repeat-single", append("reservation", single),
          append("reservation", {**single, "nonce": h("two"), "invocation_id": h("other")}, REPLAY))
    for label, edit, code in (("duplicate", {"debits": [DEBIT, DEBIT]}, "WIRE_CONSTRAINT"),
                              ("early", {"issued_at": NOW + 1}, "INVOKE_TIME_INVALID"),
                              ("expired", {"expires_at": NOW}, "INVOKE_TIME_INVALID"),
                              ("long", {"expires_at": NOW + 3601}, "INVOKE_TIME_INVALID"),
                              ("partial", {"single_use_txid": h("other")}, "WIRE_MEMBER")):
        c.add("E-journal-" + label, append("reservation", {**reservation, **edit}, code))
    large = {**reservation, "debits": [{**DEBIT, "amount": "18446744073709551615"}]}
    c.add("E-uint64-max", append("reservation", large), append("reservation", {
        **reservation, "nonce": h("two"), "invocation_id": h("different")}, "WIRE_INTEGER"))
    c.add("E-uint64-overflow", append("reservation", {**reservation, "debits": [{**DEBIT, "amount": "18446744073709551616"}]},
                                     "WIRE_MEMBER"))
    # Bridge actual verified PR 3 evidence. Subsequent reads have no off-chain
    # proof of this break and share exactly one populated, replayed v2 journal.
    old = copy.deepcopy(f)
    script = old.member.brk("release", 102)
    txid = old.member.standalone(script, 120)
    closure = {"closure_kind": "role_break", **next(iter(old.member.fact(script, txid).values()))}
    view = old.view(tip=125)
    bridge = step("bridge", bound(view), write="controller-closure",
                  fields={"closures": [closure]})
    bare = bound(view, env=f.member.role("release"))
    bare["proof_bundle"] = f.member.proofs
    before = step("role", bare, role="release", at_height=115, eval_height=105)
    after = step("role", bare, BROKEN, role="release", at_height=125, eval_height=105)
    c.add("E-durable-horizons", bridge, step("restart"), before, after)
    c.add("E-bridge-repeated", bridge, step("bridge", bound(view)))
    c.add("E-bridge-foreign", step("bridge", bound(view), "CHAIN_MISMATCH", foreign=True))
    c.add("E-journal-duplicate-closure", append("controller-closure", {"closures": [closure, closure]}, "WIRE_CONSTRAINT"))
    for cutoff in (120, 121):
        body = {"closure_kind": "role_break", "actor_id": f.member.actor, "role": "release",
                "broken_policy_sha256": f.member.pid("release"), "cutoff_height": cutoff, "confirmation_height": 120,
                "break_id": h("break"), "txid": h("publication")}
        c.add("E-break-cutoff-" + str(cutoff), append("controller-closure", {"closures": [body]}, "" if cutoff == 120 else "WIRE_INTEGER"))


def recovery_cases(c: Corpus, f: Fixture) -> None:
    # The clock fence is strict. A verified recovery can be durable while
    # admissions remain fenced, including after crash-tail completion.
    def evidence(height: int, when: int) -> J:
        chain = f.view(tip=height, now=when)["chain"]
        chain["block_times"] = {str(height): when}
        chain.update(tip_median_time_past=when, tip_header_time=when)
        return chain

    def recover(height: int, timestamp: int, **fields: Any) -> J:
        return {"fenced_at": NOW, "block_hash": cv.h(f"block{height}"), "prev_write_token": 0, "new_write_token": 1,
                "boundary_height": height, "boundary_header_time": timestamp, **fields}

    def boundary(t: int) -> J:
        return append("boundary", {"block_height": 110, "block_hash": cv.h("block110"), "header_time": t}, chain=evidence(110, t))

    closed = recover(108, NOW)
    wait = append("recovery", closed, chain=evidence(108, NOW))
    clear = boundary(NOW + 7201)
    first = request(f, f.grant())
    c.add("E-wait", wait, step("continuity", code=FENCED))
    c.add("E-wait-immediate-equal", append("recovery", recover(108, NOW + 7200),
                                           chain=evidence(108, NOW + 7200)), step("continuity", code=FENCED))
    c.add("E-wait-appends", wait, append("grant-closure", {
        "grant_id": h("grant"), "reason": "issuer_break", "effective_height": 109}, FENCED))
    c.add("E-wait-7200", wait, boundary(NOW + 7200), reserve(first, FENCED))
    c.add("E-wait-clear", wait, clear, step("restart"), step("continuity"))
    c.add("E-crash-wait", replay([record("recovery", closed)], pending=True), step("continuity", code=FENCED), clear)
    c.add("E-boundary-first", append("boundary", {"block_height": 108, "block_hash": cv.h("block108"),
                                                   "header_time": NOW}, "WIRE_MEMBER", chain=evidence(108, NOW)))
    c.add("E-recovery-no-chain", append("recovery", closed, "CHAIN_FRAME_INVALID"))
    c.add("E-recovery-header", append("recovery", closed, "CHAIN_FRAME_INVALID", chain=evidence(108, NOW + 1)))
    c.add("E-recovery-token", append("recovery", {**closed, "new_write_token": 2}, "WIRE_INTEGER", chain=evidence(108, NOW)))
    c.add("E-recovery-same-token", append("recovery", {**closed, "prev_write_token": 1}, "WIRE_INTEGER", chain=evidence(108, NOW)))
    c.add("E-recovery-repeated", wait, append("recovery", closed, "WIRE_INTEGER", chain=evidence(108, NOW)))
    c.add("E-recovery-stale-clock", reserve(first), append("recovery", {**closed, "fenced_at": NOW - 1},
                                                            "WIRE_INTEGER", chain=evidence(108, NOW)))
    c.add("E-burn-pending", reserve(first), wait, clear, step("restart"), settle(f.receipt(first["invocation"]), REPLAY))
    c.add("E-burn-pending-quota", reserve(first), wait, clear, step("restart"),
          reserve(request(f, f.grant(), view=f.view(now=NOW + 7203), nonce=h("new"),
                          issued_at=NOW + 7202, expires_at=NOW + 7300), "QUOTA_EXCEEDED"))
    instant = recover(108, NOW - 10, fenced_at=NOW - 7211)
    immediate = append("recovery", instant, chain=evidence(108, NOW - 10))
    c.add("E-recovery-issued-equal", immediate, reserve(first, REPLAY))
    same_height = recover(108, NOW - 10, fenced_at=NOW - 7211, prior_store_lost=True)
    c.add("E-epoch-loss-exact", append("recovery", same_height, chain=evidence(108, NOW - 10)),
          reserve(request(f, f.grant(not_before_height=108), issued_at=NOW - 9), "QUOTA_EXCEEDED"))
    newer = request(f, f.grant(), issued_at=NOW - 9)
    c.add("E-recovery-issued-new", immediate, reserve(newer))
    c.add("E-recovery-loss", append("recovery", {**instant, "prior_store_lost": True}, chain=evidence(108, NOW - 10)),
          step("restart"), reserve(newer, "QUOTA_EXCEEDED"))
    renewed = {**instant, "prev_write_token": 1, "new_write_token": 2}
    c.add("E-recovery-auto-loss", replay([], token=2), append("recovery", renewed,
          chain=evidence(108, NOW - 10), fields={"prior_store_lost": True}), reserve(newer, "QUOTA_EXCEEDED"))
    c.add("E-recovery-token-replay", replay([record("recovery", {**renewed, "prior_store_lost": True})], LOST))
    c.add("E-recovery-omitted-loss", replay([record("recovery", renewed)], LOST, token=2))
    for label, data, token in (("loss", renewed, 2), ("token", {**renewed, "prior_store_lost": True}, 1)):
        c.add("E-uncommitted-" + label, step("replay", {"entries": [record("recovery", data)],
                                                        "witness": witness([], token)}, LOST, token=token))
    for height in (108, 109):
        req = request(f, f.grant(single=True), issued_at=NOW - 9)
        spend(req["chain"], "single", height=height, addr=digest(req["invocation"]))
        c.add(f"E-single-boundary-{height}", immediate, reserve(req, SPENT if height == 108 else ""))



def _max_followups(body: J) -> dict[str, int]:
    """Measure independent maximal-width placeholders for all three receipt dispositions."""
    result = {}
    for verdict in ("ADMIT", "REFUSE", "UNCERTAIN"):
        lines = []
        for item in body["debits"]:
            amount = item["amount"]
            # Independent tabulation of the ratified decimal digit allowances.
            widths = {"0": ("0", "0"), "1": ("0", "1"), "2": ("1", "1"),
                      "11": ("10", "10"), "1000": ("500", "500")}
            released, settled = widths[amount]
            lines.append({**without(item, "bucket_id", "amount"), "released": released,
                          "reserved": amount, "settled": settled})
        post = {"invocation_id": body["invocation_id"], "grant_id": body["grant_id"], "verdict": verdict,
                "settlements": lines, "single_use_consumed": False, "recorded_at": 9007199254740991,
                "receipt_object_id": h("receipt"), "receipt_content_addr": h("address"), "terminal": verdict != "UNCERTAIN"}
        if verdict == "REFUSE":
            post["refusal_code"] = "F" * 64
        result[verdict] = len(encoded(record("settlement", post, 9007199254740991)))
    return result


def budget_cases(c: Corpus, f: Fixture) -> None:
    # U+20BB7 needs four UTF-8 bytes. Fix the widest canonical form at the
    # limit, then add one ASCII byte. Both case families have 32+32 meters.
    directory = copy.deepcopy(f)
    cert = certify(directory.member, [directory.reciprocal])[0]
    for staged, amount in ((False, "1"), (True, "1"), (False, "1000"), (False, "11"), (False, "2")):
        view = directory.view() if staged else f.view()
        if staged:
            view["presentation"]["cert_proof"] = cert
        rows = [{**QUOTA, "window": "seconds:60" if staged else "term"}]
        rows += [{**QUOTA, "resource": "𠮷" * 200, "unit": f"count-{i:02}"} for i in range(1, 64)]

        rows = [{**row, "max": amount} for row in rows]

        def measure() -> tuple[J, list[J], dict[str, int]]:
            debits = [{"account": "own", "scope": "grant" if i < 32 else "capability",
                       **without(q, "max"), "bucket_id": "term" if q["window"] == "term" else f"sec:{NOW}",
                       "amount": amount} for i, q in enumerate(rows)]
            cap = {"action": "agent/brief", "target": TARGET, "quotas": rows[32:]}
            g = f.grant(affiliated=staged, quotas=rows[:32], capabilities=[cap])
            data = request(f, g, view=view, requested_debits=[without(q, "bucket_id", "account") for q in debits])
            entry = expected_reservation(data, debits, expected_stages({"debits": debits}, data))
            return data, debits, {"reservation": len(encoded(record("reservation", entry))), **_max_followups(entry)}

        _, _, widths = measure()
        total = 200 * 63 * 4 + 65536 - max(widths.values())
        width, rem = divmod(total, 63)
        for i, row in enumerate(rows[1:]):
            n, more = divmod(width + (i < rem), 4)
            row["resource"] = "𠮷" * n + "a" * more
            assert len(row["resource"]) < 256
        data, debits, sizes = measure()
        assert max(sizes.values()) == 65536
        release = int(amount) // 2
        lines = [{**without(q, "amount", "bucket_id"), "settled": str(int(amount) - release), "reserved": amount,
                  "released": str(release)} for q in debits]
        receipt = f.receipt(data["invocation"], verdict="REFUSE", refusal_code="F" * 64, settlements=lines)
        prefix = "E-budget-staged" if staged else "E-budget-followup-" + amount
        accept = reserve(data, debits=debits, sizes=sizes)
        c.add(prefix + "-equal", accept, step("restart"), settle(receipt), step("restart"))
        # Alter just one resource in the capability level. The independently
        # signed invocation and all grant commitments are regenerated.
        rows[-1] = {**rows[-1], "resource": rows[-1]["resource"] + "x"}
        bad, holds, larger = measure()
        assert max(larger.values()) == 65537
        if not staged:
            assert larger["reservation"] <= 65536 < larger["REFUSE"]
        c.add(prefix + "-over", reserve(bad, "WIRE_SIZE", debits=holds, sizes=larger))


def meter_cases(c: Corpus, f: Fixture) -> None:
    # The same meter at the two levels consumes two independent buckets.
    # Selection commits to the first matching capability even if it is exhausted.
    row = {"action": "agent/brief", "target": TARGET}
    cap = {**row, "where": {"task_id": {"eq": "demo"}}, "quotas": [{**QUOTA, "max": "4"}]}
    grant = f.grant(quotas=[{**QUOTA, "max": "3"}], capabilities=[{**row, "where": {"task_id": {"eq": "x"}}}, cap, row])
    want = [{**DEBIT, "amount": "3"}, {**DEBIT, "scope": "capability", "amount": "2"}]
    inputs = [without(q, "bucket_id", "account") for q in reversed(want)]
    req = request(f, grant, requested_debits=inputs)
    reserve_both = reserve(req, debits=want)
    c.add("E-dual-order", reserve_both, step("restart"))
    c.add("E-partial-amount", reserve(request(f, grant, requested_debits=inputs[:1]), debits=[DEBIT, want[1]]))
    c.add("E-partial-amount-grant", reserve(request(f, grant, requested_debits=inputs[1:]),
                                           debits=[want[0], {**DEBIT, "scope": "capability"}]))
    # A measured zero is distinct from omitting the quota line.
    zero = {**QUOTA, "kind": "seallink/duration", "unit": "seconds", "max": "0"}
    args_zero = {**ARGUMENTS, "max_duration_sec": "0"}
    request_zero = request(f, f.grant(quotas=[QUOTA, zero]), arguments=args_zero, arguments_sha256=digest(args_zero))
    extra = {**DEBIT, "kind": zero["kind"], "unit": zero["unit"], "amount": "0"}
    c.add("E-zero-measure", reserve(request_zero, debits=[DEBIT, extra]))
    # The selected row changes, but the capability counter has the same meter identity.
    shared = f.issuer.sign("grant", {**without(grant["payload"], "quotas"), "capabilities": [
        {**row, "where": {"task_id": {"eq": task}}, "quotas": [QUOTA]} for task in ("demo", "other")]})
    args = {**ARGUMENTS, "task_id": "other"}
    on_second = request(f, shared, nonce=h("second-row"), arguments=args, arguments_sha256=digest(args))
    meter = [{**DEBIT, "scope": "capability"}]
    c.add("E-other-row-alone", reserve(on_second, debits=meter))
    c.add("E-shared-cap-counter", reserve(request(f, shared), debits=meter), step("restart"),
          reserve(on_second, "QUOTA_EXCEEDED"))
    c.add("E-dual-exhaustion", reserve_both, reserve(request(f, grant, nonce=h("new-request")), "QUOTA_EXCEEDED"))
    c.add("E-dual-minimum", reserve(request(f, grant, requested_debits=[]), debits=[DEBIT, {**DEBIT, "scope": "capability"}]))
    c.add("E-capability-duplicate", step("wire", {"env": f.grant(capabilities=[{**row, "quotas": [QUOTA, QUOTA]}])},
                                          "WIRE_CONSTRAINT"))
    for k, bad, code in (("unknown", [{**INPUT, "unit": "wrong"}], "WIRE_CONSTRAINT"),
                         ("duplicate", [INPUT, INPUT], "WIRE_CONSTRAINT"),
                         ("ceiling", [{**INPUT, "amount": "4"}], "QUOTA_EXCEEDED"),
                         ("bucket", [DEBIT], "WIRE_MEMBER")):
        c.add("E-requested-" + k, reserve(request(f, grant, requested_debits=bad), code, invalid_request=k == "bucket"))
    lines = [{**LINE, "reserved": "3", "settled": "1", "released": "2"},
             {**LINE, "scope": "capability", "reserved": "2", "settled": "2"}]
    ip = req["invocation"]
    original = [{**line, "settled": line["reserved"], "released": "0"} for line in lines]
    keep = f.receipt(ip, verdict="UNCERTAIN", settlements=original)
    close = f.receipt(ip, verdict="REFUSE", refusal_code="INVOKE_ACTION_DENIED", settlements=lines)
    c.add("E-original-hold", reserve_both, settle(keep, balance=[["term", 2], ["term", 3]]), step("restart"),
          settle(close, balance=[["term", 1], ["term", 2]]), settle(close, write="", balance=[["term", 1], ["term", 2]]))
    c.add("E-dual-conservation", reserve_both, settle(f.receipt(ip, settlements=lines[::-1]),
          balance=[["term", 1], ["term", 2]]))
    overrun = {**lines[1], "settled": "3"}
    for label, test, code in (("keys-first", [overrun], "WIRE_MEMBER"),
                               ("overrun-first", [{**lines[0], "released": "1"}, overrun], "QUOTA_EXCEEDED"),
                               ("amount", [{**lines[0], "released": "1"}, lines[1]], "WIRE_INTEGER")):
        c.add("E-dual-" + label, reserve_both, settle(f.receipt(ip, settlements=test), code))
    for window, old, new in (("seconds:60", f"sec:{NOW}", f"sec:{NOW + 60}"),
                             ("blocks:2", "blk:110", "blk:112")):
        q = {**QUOTA, "window": window}
        g = f.grant(quotas=[q], not_after_height=120)
        base = request(f, g)
        a = reserve(base, debits=[{**DEBIT, "window": window, "bucket_id": old}])
        next_one = request(f, g, view=f.view(tip=112, now=NOW + 61), issued_at=NOW + 60, nonce=h("next-bucket"))
        b = reserve(next_one, debits=[{**DEBIT, "window": window, "bucket_id": new}])
        line = {**LINE, "window": window}
        inv = base["invocation"]
        uncertain = settle(f.receipt(inv, verdict="UNCERTAIN", settlements=[line]))
        revoked = copy.deepcopy(next_one)
        spend(revoked["chain"], "grant", height=111)
        stop = reserve(revoked, SPENT, "grant-closure")
        for verdict in ("ADMIT", "REFUSE"):
            fields = {"refusal_code": "INVOKE_ACTION_DENIED"} if verdict == "REFUSE" else {}
            final = f.receipt(inv, verdict=verdict, settlements=[{**line, "settled": "0", "released": "1"}],
                              issued_at=NOW + 70, **fields)
            balance = [[old, 0], [new, 1]]
            c.add(f"E-window-final-{window.split(':')[0]}-{verdict}", a, uncertain, step("restart"), b, stop,
                  step("restart"), settle(final, balance=balance), settle(final, write="", balance=balance),
                  reserve(next_one, CLOSED))
    both = f.grant(quotas=[QUOTA, {**QUOTA, "window": "seconds:60"}])
    prev = reserve(request(f, both), debits=[DEBIT, {**DEBIT, "window": "seconds:60", "bucket_id": f"sec:{NOW}"}])
    regressed = request(f, both, view=f.view(now=NOW - 1), nonce=h("earlier"))
    c.add("E-seconds-first", prev, step("restart"), reserve(regressed, "QUOTA_CLOCK_REGRESSION"))
    # A wire-valid membership condition cannot leak staged head changes
    # when a later quota check refuses.
    no = request(f, f.grant(affiliated=True, auth=True, quotas=[{**QUOTA, "max": "0"}]))
    c.add("E-no-staged-head-leak", reserve(no, "QUOTA_EXCEEDED"))


def retry_cases(c: Corpus, f: Fixture) -> None:
    g = f.grant(single=True)
    req = request(f, g)
    ip = req["invocation"]
    txid = spend(req["chain"], "single", addr=digest(ip))
    first = reserve(req)
    uncertain = f.receipt(ip, verdict="UNCERTAIN")
    hold = settle(uncertain)
    retry = reserve(req, write="", result="UNCERTAIN")
    other = request(f, g, view=without(req, "invocation", "grant"), nonce=h("second"))
    final = f.receipt(ip)
    c.add("E-held-single-retry", first, hold, step("restart"), retry, settle(uncertain, write=""),
          settle(final, consumed=True), step("restart"), settle(final, write=""), reserve(req, REPLAY))
    c.add("E-single-other-pending", first, reserve(other, REPLAY))
    c.add("E-single-other-uncertain", first, hold, reserve(other, REPLAY))
    c.add("E-single-other-terminal", first, settle(final, consumed=True), reserve(other, REPLAY))
    different = f.receipt(ip, verdict="UNCERTAIN", diagnostic="other")
    c.add("E-held-single-conflict", first, hold, settle(different, REPLAY))
    missing = copy.deepcopy(req)
    del missing["chain"]["txs"][txid]
    c.add("E-single-missing-spender", reserve(missing, DOWN, incomplete=True))
    malformed = copy.deepcopy(req)
    malformed["chain"]["txs"][txid]["outputs"]["0"]["script_pubkey_hex"] = "6a05534c4e4b112201"
    c.add("E-single-malformed", reserve(malformed, "CHAIN_FRAME_INVALID"))
    anonymous = copy.deepcopy(req)
    del anonymous["chain"]["txs"][txid]["inputs"][0]["witness"][1]
    c.add("E-single-unattributed", reserve(anonymous, DOWN))
    # Tip fields travel as a pair. When present, both must describe an
    # observed block on the pinned chain, independently of the executor signature.
    direct = request(f, f.grant())
    inv = direct["invocation"]
    tip, block_hash = direct["chain"]["tip_height"], direct["chain"]["tip_hash"]
    valid = f.receipt(inv, tip_height=tip, tip_hash=block_hash)
    c.add("E-tip-pair", reserve(direct), step("settle", {"receipt": valid, "chain": direct["chain"]}, write="settlement"))
    c.add("E-tip-required-chain", reserve(direct), settle(valid, "CHAIN_MISMATCH"))
    bad = f.receipt(inv, tip_height=tip - 1, tip_hash=block_hash)
    c.add("E-tip-mismatch", reserve(direct), step("settle", {"receipt": bad, "chain": direct["chain"]}, "CHAIN_MISMATCH"))
    c.add("E-tip-cross-chain", reserve(direct), step("settle", {"receipt": valid,
          "chain": {**direct["chain"], "network": "namecoin:main", "genesis": wire.GENESIS}}, "CHAIN_MISMATCH"))
    for key, value in (("tip_height", tip), ("tip_hash", block_hash)):
        c.add("E-tip-" + key, step("wire", {"env": f.receipt(inv, **{key: value})}, "WIRE_MEMBER"))
    for length in (3, 4, 64, 65):
        env = f.receipt(inv, verdict="REFUSE", refusal_code="Z" * length)
        c.add("E-code-width-" + str(length), step("wire", {"env": env}, "" if 4 <= length <= 64 else "WIRE_MEMBER"))




def control_cases(c: Corpus, f: Fixture) -> None:
    # Wire and seal failures are independent of whether a client has
    # previously journaled a head. No failure can update that head.
    base = bound(f.view(), proof=f.auth)
    txid = seal("auth")["txid"]
    for name, transform in (
            ("creator", lambda tx: tx.update(inputs=[])),
            ("output", lambda tx: tx["outputs"]["0"].update(script_pubkey_hex="0014" + "11" * 20)),
            ("unknown", lambda tx: tx["outputs"]["0"].update(absent_from_utxo=True))):
        case = copy.deepcopy(base)
        transform(case["chain"]["txs"][txid])
        c.add("A-seal-" + name, step("set", case, DOWN))
    for i, (height, eval_height, code) in enumerate(((101, 110, SPENT), (110, 110, SPENT), (109, 108, ""))):
        item = copy.deepcopy(base)
        spend(item["chain"], "auth", height=height)
        c.add(f"A-seal-evaluation-{i}", step("set", item, code, eval_height=eval_height))
    bad_spend = copy.deepcopy(base)
    spent = spend(bad_spend["chain"], "auth")
    bad_spend["chain"]["txs"][spent]["inputs"][0]["script_sig_hex"] = "00"
    c.add("A-spend-witness", step("set", bad_spend, DOWN))
    malformed = {**f.auth["entry"], "key": {**f.auth["entry"]["key"], "pk": "AA"}}
    nonkey = copy.deepcopy(f)
    nonkey.auth = proof(f.member.common, "auth", malformed)
    nonkey.member.anchor(nonkey.auth)
    c.add("A-nonkey", step("set", bound(nonkey.view(), proof=nonkey.auth), "WIRE_KEY"))
    # A coherent path under an unselected root still fails head binding.
    foreign = proof(f.member.common, "auth", {**f.auth["entry"], "label": "work2"})
    c.add("A-other-root", step("set", {**base, "proof": {**foreign, "head": f.auth["head"]}}, "AUTH_KEY_UNPINNED"))
    updated = copy.deepcopy(f)
    moved = {**f.auth, "head": {**f.auth["head"], "controller_epoch": 2}}
    updated.member.anchor(moved)
    c.add("A-head-epoch", step("set", bound(updated.view(), proof=moved), MISMATCH))
    bad = copy.deepcopy(f)
    invalid = copy.deepcopy(f.auth["entry"])
    invalid["seal"]["script_policy"]["pk"] = "02" + "ff" * 32
    bad.auth = proof(f.member.common, "auth", invalid)
    bad.member.anchor(bad.auth)
    c.add("A-script", step("set", bound(bad.view(), proof=bad.auth), "CHAIN_SCRIPT_UNSUPPORTED"))
    alternate = copy.deepcopy(f)
    statement = f.statement()
    new = certify(alternate.member, [statement])[0]
    v = alternate.view()
    key = new["proof"]["key_str"]
    other = sl.smt_prove({key: new["proof"]["value"], "cert:" + h("other"): h("opaque")}, key)
    c.add("A-other-tree", step("statement", bound(v, env=statement, cert_proof={**new, "proof": other}),
                                MISMATCH, details={"selection_status": "not_selected"}))
    # Synthesizing a different role list in the member leaf cannot be
    # repaired by a statement that does attest the requested role.
    for label, fields in (("roles", {"roles": ["reader"]}), ("member", {"member_actor_id": h("different")})):
        other = copy.deepcopy(f)
        other.members = proof(f.org.common, "members", {**f.members["entry"], **fields})
        other.org.anchor(other.members)
        mid = digest(other.members["entry"])
        other.reciprocal = f.statement(subject={**f.subject, "member_entry_id": mid})
        ref = {**other.aff, "member_entry_id": mid, "reciprocal_statement_id": digest(other.reciprocal["payload"])}
        c.add("D-linked-" + label, reserve(request(other, other.grant(affiliation_ref=ref)), AFF_INVALID))
    for auth in (False, True):
        g = f.grant(auth=auth)
        for event in ("end", "bump"):
            changed = request(f, g, view=f.view(recipient=event))
            c.add(f"D-current-recipient-{event}-{int(auth)}",
                  reserve(changed, ENDED if event == "end" else CLOSED, "grant-closure"), reserve(changed, CLOSED))
        new = f.grant(recipient={**g["payload"]["recipient"], "controller_epoch": 2})
        future = request(f, new, controller_epoch=2)
        c.add(f"D-future-recipient-{int(auth)}", reserve(future, "DEVICE_UNAUTHORIZED" if auth else cv.INVALID))
    c.add("D-auth-missing-manifest", reserve(request(f, f.grant(auth=True), view=_without_manifests(f)), "MANIFEST_UNAVAILABLE"))
    c.add("D-expected-auth-head", reserve(request(f, f.grant(auth=True, affiliated=True),
                                                 view=_without_manifests(f)), AFF_MISSING))
    c.add("D-role-change", reserve(request(f, f.grant(), view=f.view(issuer="rotate-grant")), "WIRE_SIGNATURE"))
    for at in (100, 110):
        src = copy.deepcopy(f)
        src.issuer.standalone(src.issuer.brk("grant", cutoff=at), 110)
        req = request(src, src.grant())
        c.add(f"D-break-edge-{at}", reserve(req, BROKEN, "grant-closure"), reserve(req, CLOSED))
    data = request(f, f.grant())
    c.add("E-other-chain-store", reserve(data, "CHAIN_MISMATCH", foreign_scope=True))
    c.add("E-closed-config", reserve({**data, "executor_cfg": {**data["executor_cfg"], "other": 1}}, "WIRE_MEMBER", invalid_request=True))
    c.add("E-malformed-snapshot", reserve({**data, "chain": {**data["chain"], "unexpected": 123}},
                                          "NAME_HISTORY_UNAVAILABLE", invalid_request=True))
    c.add("E-unregistered", reserve(request(f, f.grant(), action="unknown/entry"), "ACTION_UNSUPPORTED"))
    c.add("E-witness-token-type", step("replay", {"entries": [], "witness": witness([])}, FENCED, token=True))
    c.add("E-witness-uint53-max", step("continuity", code=FENCED, witness_patch={"pos": 9007199254740991}))
    c.add("E-witness-uint53-over", step("continuity", code=LOST, witness_patch={"pos": 9007199254740992}))
    c.add("E-clock-max", reserve(data), settle(f.receipt(data["invocation"]), now_unix=9007199254740991))
    c.add("E-clock-zero", reserve(data), settle(f.receipt(data["invocation"]), "QUOTA_CLOCK_REGRESSION", now_unix=0))


def _without_manifests(f: Fixture) -> J:
    v = f.view()
    v["presentation"]["recipient"]["proof_bundle"]["manifests"] = {}
    return v




def precedence_cases(c: Corpus, f: Fixture) -> None:
    # A path and a leaf can agree with each other while both identify
    # a different actor from the authenticated manifest.
    other = copy.deepcopy(f)
    foreign = {**other.member.common, "actor_id": other.org.actor}
    other.auth = proof(foreign, "auth", {**other.auth["entry"], "actor_id": other.org.actor})
    other.member.anchor(other.auth)
    c.add("A-foreign-consistent", step("set", bound(other.view(), proof=other.auth), MISMATCH))

    # The peer's acceptance pins the exact record, but names the wrong
    # subject. A record ID check cannot substitute for the direction check.
    managed = copy.deepcopy(f)
    subject = f.statement(subject={"relation": "managed-by", "direction_role": "subject",
                                    "peer_actor_id": f.org.actor, "peer_controller_epoch": 1})
    acceptance = f.org.role("statement", signer="manifest", statement_kind="identity-link", seq=1,
                            not_before=100, not_after=120, subject={"relation": "managed-by", "direction_role": "manager",
                            "peer_actor_id": f.issuer.actor, "peer_controller_epoch": 1, "managed_statement_id": digest(subject["payload"])})
    head = certify(managed.member, [subject])[0]
    accepted = certify(managed.org, [acceptance])[0]
    snap = managed.view()
    manager = {**snap["presentation"]["organization"], "statement": acceptance, "cert_proof": accepted}
    c.add("B-manager-wrong-peer", step("statement", bound(snap, env=subject, cert_proof=head, manager=manager), AFF_INVALID))

    # An authentic current key may have been added after issuance.
    # Replaying a previous manifest to authorize this device is incorrect.
    recent = copy.deepcopy(f)
    key = f.grant(auth=True)
    recent.member.previous_pins = [recent.member.manifest(seq=1, sets={})]
    recent.member.pin = recent.member.manifest(seq=2, sets={"auth": {"seq": 1, "root_sha256": digest(f.auth["head"])}})
    c.add("D-new-device-current", reserve(request(recent, key)))
    future = copy.deepcopy(f)
    future.reciprocal = f.statement(subject={**f.subject, "peer_controller_epoch": 2})
    g = f.grant(affiliation_ref={**f.aff, "org_controller_epoch": 2,
                                "reciprocal_statement_id": digest(future.reciprocal["payload"])})
    c.add("D-agree-on-future", reserve(request(future, g), AFF_INVALID))

    # A failed store check takes priority even over malformed live input.
    c.add("E-fence-before-wire", append("nonce", {"x": 1}, FENCED, witness_patch={"active_write_token": 2}))
    g = f.grant()
    broken_chain = request(f, g, view=f.view())
    broken_chain["chain"].update(unexpected=True, node_reachable=False)
    c.add("E-schema-first", reserve(broken_chain, "NAME_HISTORY_UNAVAILABLE", invalid_request=True))
    expired = request(f, g, expires_at=NOW, omit=("arguments",))
    c.add("E-expiry-first", reserve(expired, "INVOKE_TIME_INVALID"))
    lost = {"fenced_at": NOW - 7211, "block_hash": cv.h("block108"), "prev_write_token": 0,
            "new_write_token": 1, "boundary_height": 108, "boundary_header_time": NOW - 10}
    c.add("E-recovery-first", replay([record("recovery", lost)]), reserve(request(f, g, omit=("arguments",)), REPLAY))
    # Equal UTC bucket starts are permitted when there is capacity left.
    meter = {**QUOTA, "window": "seconds:60", "max": "2"}
    same = f.grant(quotas=[meter])
    charges = [{**DEBIT, "window": "seconds:60", "bucket_id": f"sec:{NOW}"}]
    c.add("E-seconds-same", reserve(request(f, same), debits=charges), step("restart"),
          reserve(request(f, same, nonce=h("again")), debits=charges))
    first = request(f, g)
    ip = first["invocation"]
    hold = settle(f.receipt(ip, verdict="UNCERTAIN"))
    conflict = f.receipt(ip, verdict="UNCERTAIN", settlements=[])
    c.add("E-uncertain-conflict-first", reserve(first), hold, settle(conflict, REPLAY))
    single = f.grant(single=True)
    earlier = request(f, single)
    spend(earlier["chain"], "single", addr=digest(earlier["invocation"]))
    current = request(f, single, nonce=h("locked"))
    spend(current["chain"], "single", addr=digest(current["invocation"]))
    c.add("E-single-changed-owner", reserve(earlier), reserve(current, REPLAY))
    # More than 32 authenticated controller facts cannot be split across writes.
    many = copy.deepcopy(f)
    for i in range(33):
        many.issuer.standalone(many.issuer.brk(cv.ROLES[i % len(cv.ROLES)], cutoff=100 + i // len(cv.ROLES)), 110)
    c.add("D-combined-over-capacity", reserve(request(many, g), "WIRE_SIZE"))
    at_limit = request(many, g)
    latest = at_limit["presentation"]["issuer"]["proof_bundle"]["break_txids"].pop()
    del at_limit["chain"]["txs"][latest]
    c.add("D-combined-at-capacity", reserve(at_limit, BROKEN, "grant-closure"))




def interoperability_cases(c: Corpus, f: Fixture) -> None:
    # Two fresh clients receive independently pinned certificates. Reusing
    # the first spelling's scope at the same sequence cannot reset a head.
    examples = []
    for i, (endpoint, _) in enumerate(_ENDPOINT_LITERALS):
        data = selected(f, f.transport("https-tls-spki", "sha256-spki", h("spki"), endpoint=endpoint))
        examples.append(data)
        c.add(f"B-uri-select-{i:02}", selection(data, write=True))
    canonical, alias, other_case, root, other_port = examples[:5]
    c.add("B-uri-alias-conflict", selection(canonical, write=True), step("transport", alias, ROLLBACK))
    for label, other in (("query-case", other_case), ("root-slash", root), ("port", other_port), ("path", examples[-1])):
        c.add("B-uri-distinct-" + label, selection(canonical, write=True), selection(other, write=True))
        c.add("B-uri-splice-" + label, selection({**canonical, "env": other["env"]}, MISMATCH, status="not_selected"))

    # Vary currentness independently of canonical body bytes. Refusals
    # never commit a selected head, even for a valid current certificate.
    body, salt = encoded({"display_name": "reader"}), h("opening")
    env = f.statement(statement_kind="profile-section", subject={"section_kind": "example.org/details", "visibility": "private"},
                      body_sha256=tag_hash("seallink-clause/1", bytes.fromhex(salt) + body))
    valid = {**selected(f, env), "body_salt_hex": salt, "body_hex": body.hex()}
    stale = copy.deepcopy(valid)
    stale["cert_proof"]["head"]["seq"] += 1
    changed = encoded({"display_name": "changed"}).hex()
    for name, data, proof_error in (("current", valid, ""), ("missing", without(valid, "cert_proof"), "MANIFEST_UNAVAILABLE"),
                                    ("stale", stale, MISMATCH)):
        for variant, value in (("exact", body.hex()), ("different", changed)):
            error = proof_error or ("WIRE_VALUE" if value != body.hex() else "")
            c.add(f"B-opening-{name}-{variant}", step("disclosure", {**data, "body_hex": value}, error,
                                                        "" if error else "statement-head", require_current_cert=True))
    for style, extra in (("signed", {}), ("past", {"eval_height": 105}), ("horizon", {"at_height": 106})):
        snapshot = without(valid, "cert_proof") if style == "signed" else stale
        c.add(f"B-opening-{style}-snapshot", step("disclosure", snapshot, details={"selection_status": "signed_only"}, **extra),
              step("disclosure", {**snapshot, "body_hex": changed}, "WIRE_VALUE", **extra))
    c.add("B-opening-retry", step("disclosure", {**valid, "body_hex": changed}, "WIRE_VALUE"),
          step("disclosure", valid, write="statement-head"))

    # Admission preserves both selection details when a current directory
    # cannot authenticate the stale head. Compare byte and object modes.
    grant = f.grant(affiliated=True)
    failed = request(f, grant)
    failed["presentation"]["cert_proof"]["head"]["seq"] += 1
    expected = {"scope_key": fixture_head(f.reciprocal["payload"])["scope_key"], "selection_status": "not_selected"}
    for mode in (False, True):
        suffix = "bytes" if mode else "object"
        c.add("D-stale-projection-" + suffix, reserve(failed, MISMATCH, raw=mode, details=expected))
        req = request(f, grant)
        c.add("E-signed-projection-" + suffix, reserve(req, raw=mode), settle(f.receipt(req["invocation"]), raw=mode))


def build_suite() -> J:
    c = Corpus()
    first, second = Fixture(ML), Fixture(SLH)
    unsigned_cases(c, first)
    for f in (first, second):
        set_cases(c, f)
    directory_cases(c, first)
    role_cases(c, first)
    relationship_cases(c, first)
    disclosure_cases(c, first)
    transport_cases(c, first)
    size_cases(c, first)
    for f in (first, second):
        bilateral_cases(c, f)
    phase_cases(c, first)
    single_cases(c, first)
    capability_cases(c, first)
    journal_cases(c, first)
    recovery_cases(c, first)
    meter_cases(c, first)
    retry_cases(c, first)
    budget_cases(c, first)
    control_cases(c, first)
    precedence_cases(c, first)
    interoperability_cases(c, first)
    return c.data


def unpack(call: J, suite: J, used: set[str] | None = None) -> J:
    def expand(name: str, addr: str) -> Any:
        if used is not None:
            used.add(addr)
        return _transform(name, suite["objects"][addr], expand)
    return {k: expand(k, addr) for k, addr in call["inputs"].items()}


def _wire(call: J, data: J, suite: J, verifier: sv.Tier1Verifier) -> str:
    op = call["operation"]
    args = {key: call[key] for key in ("expected_type", "policy_cfg") if key in call}
    if op == "wire":
        env = data["env"]
        raw = encoded(env)
        assert len(raw) == call.get("size", len(raw))
        if "payload_size" in call:
            assert "affiliation_ref" in env["payload"] and len(encoded(env["payload"])) == call["payload_size"]
        ok, result = verifier.verify_v2_wire_bytes(raw, **args)
    elif op == "older-reader":
        schema = suite["older_" + call.get("reader", "grant") + "_schema"]
        if "baseline" in data:
            envelope_schema = {**schema, "$ref": "#/$defs/EnvelopeV2"}
            assert data["payload"] == data["baseline"]["payload"]
            assert not sv.validate_against_schema(envelope_schema, data["baseline"])
        return sv.validate_against_schema(schema, data["payload"]) or ""
    elif op == "signer":
        text = data["encoded"]
        if "chars" in call:
            assert len(text) == call["chars"] and "affiliation_ref" in data["payload"]
        raw = sl.decode_grant_signer_payload_v2(text)
        assert "payload" in data and raw == encoded(data["payload"])
        return ""
    elif op == "kem":
        return "" if sl.validate_v2_kem_pubkey(data["key"]["alg"], data["key"]["pk"]) else "WIRE_KEY"
    else:
        raise ValueError(f"Unknown wire helper {op}")
    return "" if ok else result


OPERATIONS = {"unsigned": "verify_v2_unsigned_bytes", "unsigned-object": "verify_v2_unsigned_object",
              "set": "verify_set_entry_v2", "statement": "verify_statement_v2",
              "transport": "verify_transport_binding_v2", "disclosure": "verify_private_section_disclosure_v2",
              "reserve": "admit_and_reserve_v2", "settle": "settle_invocation_v2", "role": "verify_v2_role_authority"}


_SIGNED_FIELDS = ("raw_or_env", "stmt_env", "invocation", "grant", "receipt")


def request_fields(call: J, data: J) -> J:
    """Build the public JSON projection, including deliberately malformed probes."""
    args = dict(data)
    for k in ("at_height", "eval_height", "policy_cfg", "now_unix", "role", "expected_type",
              "local_host_id", "is_foreign_service", "require_current_cert"):
        if k in call:
            args[k] = call[k]
    op = call["operation"]
    if "env" in args:
        args["stmt_env" if op == "disclosure" else "raw_or_env"] = args.pop("env")
    if op == "unsigned":
        raw = encoded(args.pop("obj"))
        if call.get("spaces"):
            raw = b"{ " + raw[1:]
        if "raw_hex" in call:
            raw = bytes.fromhex(call["raw_hex"])
        assert len(raw) == call.get("size", len(raw))
        args["raw_hex"] = args.pop("raw_override", raw.hex())
    if call.get("raw"):
        for key in _SIGNED_FIELDS:
            if key in args:
                args[key] = {"raw_hex": encoded(args[key]).hex()}
    if call.get("text_body"):
        args["body_hex"] = bytes.fromhex(args["body_hex"]).decode("utf-8")
    return args


def _live(call: J, data: J, verifier: sv.Tier1Verifier, journal: Any, *, projection: J | None = None) -> Any:
    """Decode the same request fields that the contract sweep validates."""
    op = call["operation"]
    args = request_fields(call, data) if projection is None else dict(projection)
    if op == "unsigned":
        raw = args.pop("raw_hex")
        return verifier.verify_v2_unsigned_bytes(bytes.fromhex(raw) if isinstance(raw, str) else raw, **args)
    if op == "unsigned-object":
        return verifier.verify_v2_unsigned_object(**args)
    if "chain" in args:
        args["chain"] = sv.ChainView(args["chain"])
    for key in _SIGNED_FIELDS:
        if key in args and isinstance(args[key], dict) and set(args[key]) == {"raw_hex"}:
            args[key] = bytes.fromhex(args[key]["raw_hex"])
    if op == "disclosure":
        body = args.pop("body_hex")
        args["body_bytes"] = body if call.get("text_body") else bytes.fromhex(body)
        return verifier.verify_private_section_disclosure_v2(**args, journal_v2=journal)
    return getattr(verifier, OPERATIONS[op])(**args, journal=journal)


def _journal_call(call: J, data: J, v: sv.Tier1Verifier, j: sv.FencedJournalV2) -> tuple[str, sv.FencedJournalV2]:
    op = call["operation"]
    if op == "append":
        chain = sv.ChainView(data["chain"]) if "chain" in data else None
        j.append(call["kind"], data["body"], chain=chain, expected_pos=call.get("expected_pos"))
    elif op == "restart":
        replayed = sv.FencedJournalV2.replay_persisted_entries(
            JOURNAL_ID, [encoded(e) for e in j.entries], chain_scope=SCOPE, external_witness=j.external_witness,
            write_token=j.write_token, store_commitment=j.commitment)
        assert replayed.state == j.state and replayed.entries == j.entries and replayed.pos == j.pos
        return "", replayed
    elif op == "replay":
        witness = copy.deepcopy(data.get("witness"))
        original = copy.deepcopy(witness)
        try:
            replayed = sv.FencedJournalV2.replay_persisted_entries(
                JOURNAL_ID, data["entries"], chain_scope=SCOPE if not call.get("omit_scope") else None,
                external_witness=witness, write_token=call.get("token", 1), store_commitment=call.get("store_commitment"))
        except ValueError:
            assert witness == original
            raise
        assert isinstance(replayed, sv.FencedJournalV2) and replayed.entries == data["entries"]
        assert "witness_after" in data
        desired = data["witness_after"]
        assert witness == desired
        assert replayed.commitment == desired["commitment"] and replayed.pos == desired["pos"]
        return "", replayed
    elif op == "bridge":
        scope = SCOPE if not call.get("foreign") else ("namecoin:main", wire.GENESIS)
        old = sv.FencedJournal(h("old"), chain_scope=scope, external_witness={})
        if not call.get("foreign"):
            _, err = v.resolve_controller_v2(data["name"], sv.ChainView(data["chain"]), data["proof_bundle"],
                                              require_role="release", journal=old)
            assert err == BROKEN
        prior = copy.deepcopy(old.external_witness)
        code = j.import_controller_closures(old)
        assert not old.entries and prior == old.external_witness
        return code or "", j
    elif op == "init":
        assert sl.journal_commit_init_v2(**data["params"]) == initial_commitment()
    elif op == "hash":
        assert sl.journal_commit_step_v2(data["previous"], data["entry"]) == step_commitment(data["previous"], data["entry"])
    else:
        assert op == "continuity"
        return j.check_continuity() or "", j
    return "", j


def expected_reservation(data: J, debits: list[J], staged: J) -> J:
    env, executor = data["invocation"], data["executor_cfg"]["executor"]
    p = env["payload"]
    expected = {"invocation_id": digest(p), "invocation_content_addr": digest(env), "grant_id": p["grant_id"],
                "nonce": p["nonce"], "issued_at": p["issued_at"], "expires_at": p["expires_at"],
                "caller_actor_id": p["actor_id"], "caller_controller_epoch": p["controller_epoch"],
                "executor_actor_id": executor["actor_id"], "executor_controller_epoch": executor["controller_epoch"],
                "executor_policy_sha256": executor["policy_sha256"], "recorded_at": data["chain"]["now"],
                "debits": debits, **staged}
    rev = data["grant"]["payload"]["revocation"]
    if rev.get("kind") == "single_use":
        ref = rev["seal"]
        expected.update(single_use_seal=without(ref, "script_policy"),
                        single_use_txid=data["chain"]["txs"][ref["txid"]]["outputs"]["0"]["spent_by_txid"])
    return expected


def expected_stages(call: J, data: J) -> J:
    gp = data["grant"]["payload"]
    pres = data["presentation"]
    result = {}
    heads = []
    needs_member = gp["recipient"].get("mode") == "auth_set"
    keys = ["recipient"] if needs_member else []
    if "affiliation_ref" in gp:
        keys.append("organization")
        if "cert_proof" in pres and not call.get("retained_member"):
            if not needs_member:
                keys.append("recipient")
            p = pres["reciprocal_statement"]["payload"]
            result["statement_heads"] = [fixture_head(p)]
    for k in keys:
        manifests = pres[k]["proof_bundle"]["manifests"]
        env = max(manifests.values(), key=lambda env: env["payload"]["seq"])
        m = env["payload"]
        heads.append({"actor_id": m["actor_id"], "controller_epoch": m["controller_epoch"],
                      "seq": m["seq"], "manifest_content_addr": digest(env)})
    if heads:
        result["manifest_heads"] = heads
    marks = []
    for debit in call.get("debits", [DEBIT]):
        if debit["window"].startswith("seconds:"):
            marks.append({"grant_id": digest(gp), "last_sec_bucket": int(debit["bucket_id"][4:]),
                          **without(debit, "account", "bucket_id", "amount")})
    if marks:
        result["clock_watermarks"] = marks
    return result


def _check_write(j: sv.FencedJournalV2, prior: J, call: J, data: J) -> None:
    # Calculate each commitment with an independent encoder. Extra writes,
    # unexpected changes of token and unbound postconditions fail this row.
    count = call.get("writes", 1)
    assert j.pos == prior["pos"] + count and j.pos == len(j.entries)
    commitment = prior["commitment"]
    for i, entry in enumerate(j.entries[-count:], start=prior["pos"] + 1):
        assert entry == record(call["write"], entry["body"], i, commitment)
        commitment = step_commitment(commitment, entry)
    assert j.commitment == commitment and j.external_witness == {**prior, "pos": j.pos, "commitment": commitment}
    body = j.entries[-count]["body"]
    for k, v in call.get("fields", {}).items():
        assert body.get(k) == v, (k, body.get(k), v)
    if call["operation"] == "reserve":
        assert body["grant_id"] == digest(data["grant"]["payload"])
        if call["write"] == "reservation":
            expected = expected_reservation(data, call.get("debits", [DEBIT]), expected_stages(call, data))
            assert body == expected and j.state.pending[expected["invocation_id"]] == expected, (
                set(body) ^ set(expected), [k for k in body if body[k] != expected.get(k)])
            for key in ("manifest_heads", "statement_heads"):
                for head in expected.get(key, []):
                    assert head in j.state.heads.values()
            for w in expected.get("clock_watermarks", []):
                key = tuple(w[k] for k in ("grant_id", "scope", "kind", "resource", "unit", "window"))
                assert j.state.clocks[key] == w["last_sec_bucket"]
        if call["write"] == "grant-closure":
            assert j.state.grants.get(body["grant_id"]) == body
            if "provenance" in call:
                assert body.get("controller_closures") == call["provenance"]
                for item in call["provenance"]:
                    assert without(item, "closure_kind") in j.state.facts.values()
    elif call["operation"] == "settle":
        env = data["receipt"]
        p = env["payload"]
        terminal = p["verdict"] != "UNCERTAIN"
        assert body["receipt_object_id"] == digest(p) and body["receipt_content_addr"] == digest(env)
        assert body["verdict"] == p["verdict"] and body["settlements"] == p.get("settlements", [])
        assert body["single_use_consumed"] == call.get("consumed", False)
        assert body["terminal"] == terminal and (p["invocation_id"] in j.state.settled) == terminal
        assert (p["invocation_id"] in j.state.pending) != terminal
        assert (p["invocation_id"] in j.state.uncertain) != terminal
    elif call["write"] == "statement-head":
        assert body == fixture_head(data["env"]["payload"])
        if count == 2:
            assert j.entries[-1]["body"] == fixture_head(data["manager"]["statement"]["payload"])


def _check_contract(op: str, call: J, inputs: J, prior: J, entries: list[J], token: int,
                    result: Any, checked: set[str]) -> None:
    """Check every projected call after dispatch, including all refusal outputs."""
    name = OPERATIONS[op]
    req = {"operation": name, "inputs": inputs}
    if op in ("unsigned", "unsigned-object"):
        ok, obj = result
        output = {"operation": name, "verdict": "PASS" if ok else "REFUSE", "journal_writes": [],
                  ("value" if ok else "refusal_code"): obj}
    else:
        if not call.get("omit_journal"):
            req["journal_v2"] = {"entries": entries, "witness": prior, "write_token": token,
                                 "store_commitment": prior["commitment"]}
        output = {"operation": name, "verdict": result.verdict, "journal_writes": result.journal_writes, **result.details}
        if result.refusal_code:
            output["refusal_code"] = result.refusal_code

    request_schema = "runner-contract.schema.json#/$defs/CoreV2Request"
    result_schema = "runner-contract.schema.json#/$defs/CoreV2Result"
    error = sv.validate_against_schema(request_schema, req)
    malformed = call.get("invalid_request", False)
    if type(malformed) is not bool or (malformed and output["verdict"] != "REFUSE"):
        raise AssertionError((name, "invalid_request requires a refusal"))
    if error != ("WIRE_MEMBER" if malformed else None):
        raise AssertionError((name, "request", error, malformed))
    if sv.validate_against_schema(result_schema, output):
        raise AssertionError((name, "result", output["verdict"]))
    # One paired closure control per method supplements the complete sweep.
    if not call["code"] and op not in checked:
        assert sv.validate_against_schema(request_schema, {**req, "unexpected": 1}) == "WIRE_MEMBER"
        assert sv.validate_against_schema(result_schema, {**output, "unexpected": 1}) == "WIRE_MEMBER"
        checked.add(op)
    if call.get("raw") and not call["code"]:
        for k in _SIGNED_FIELDS:
            if k not in inputs:
                continue
            wrapper = inputs[k]
            assert set(wrapper) == {"raw_hex"}
            for bad in (wrapper["raw_hex"], {**wrapper, "unexpected": 1}, {"raw_hex": "f"}):
                assert sv.validate_against_schema(request_schema, {**req, "inputs": {**inputs, k: bad}}) == "WIRE_MEMBER"
    if op == "reserve" and "selection_status" in output:
        for field in ("selection_status", "scope_key"):
            assert sv.validate_against_schema(result_schema, without(output, field)) == "WIRE_MEMBER"
        assert sv.validate_against_schema(result_schema, {**output, "refusal_code": "SEAL_UNAVAILABLE"}) == "WIRE_MEMBER"


def execute_case(case: J, suite: J, *, contracts: set[str] | None = None) -> tuple[str, str]:
    """Replay all calls against one fresh chain-scoped journal. Each call has an exact effect."""
    # Four already-published, sealed mail examples now execute under mail-v1.
    # The unsealed control deliberately runs on Core alone to test precedence.
    modules = {"core"}
    for call in case["steps"]:
        if call["operation"] == "reserve":
            packet = unpack(call, suite)
            if (packet["invocation"]["payload"]["action"].startswith("mail/")
                    and packet["grant"]["payload"]["revocation"].get("mode") == "seal"):
                modules.add("mail-v1")
    journal = sv.FencedJournalV2(JOURNAL_ID, chain_scope=SCOPE, enabled_modules=modules)
    assert journal.commitment == initial_commitment()
    for call in case["steps"]:
        op, data = call["operation"], unpack(call, suite)
        profiles = frozenset({"seallink_v1"} if call.get("disabled") else {"seallink_v2"})
        scope = ("regtest", cv.GENESIS) if call.get("legacy_pin") else SCOPE
        v = sv.Tier1Verifier(*scope, enabled_profiles=profiles, enabled_modules=modules,
                             operator_min_depth=call.get("operator_min_depth", 1),
                             recency_k=call.get("recency_k"))
        if call.get("foreign_scope"):
            journal = sv.FencedJournalV2(JOURNAL_ID, chain_scope=("namecoin:main", wire.GENESIS))
        journal.external_witness.update(call.get("witness_patch", {}))
        prior = copy.deepcopy(journal.external_witness)
        before = copy.deepcopy((journal.pos, journal.commitment, journal.entries, journal.state))
        result = None
        if "sizes" in call:
            expected = expected_reservation(data, call["debits"], expected_stages(call, data))
            candidate = record("reservation", expected)
            assert call["sizes"] == {"reservation": len(encoded(candidate)), **_max_followups(expected)}
            assert sv._followup_sizes_v2(candidate) == _max_followups(expected)
        try:
            if op in ("wire", "signer", "older-reader", "kem"):
                code = _wire(call, data, suite, v)
            elif op in OPERATIONS:
                projection = request_fields(call, data)
                response = _live(call, data, v, None if call.get("omit_journal") else journal, projection=projection)
                if contracts is not None and op != "role":
                    _check_contract(op, call, projection, prior, before[2], journal.write_token, response, contracts)
                if op in ("unsigned", "unsigned-object"):
                    ok, value = response
                    code = "" if ok else value
                else:
                    result = response
                    code = result.refusal_code or ""
                    assert result.verdict == ("REFUSE" if code else call.get("result", "ADMIT")), result.verdict
                    if code == call["code"]:
                        for k, expected in call.get("details", {}).items():
                            assert result.details.get(k) == expected, (k, result.details.get(k), expected)
            else:
                code, journal = _journal_call(call, data, v, journal)
        except ValueError as exc:
            if op in OPERATIONS:
                raise
            code = str(exc)
        if code != call["code"]:
            return ("REFUSE" if code else "PASS", code) if call is case["steps"][-1] else ("PRIOR", code)
        if call["write"]:
            _check_write(journal, prior, call, data)
        elif op != "replay" or code:
            assert journal.external_witness == prior
            assert (journal.pos, journal.commitment, journal.entries, journal.state) == before
        if result is not None:
            assert result.journal_writes == (journal.entries[-call.get("writes", 1):] if call["write"] else [])
        if "balance" in call:
            assert sorted((key[-1], amount) for key, amount in journal.state.charges.items()) == [
                tuple(row) for row in call["balance"]]
        assert journal.staged_entry is None
        assert all(e["type"] == "seallink-journal-entry/2" for e in journal.entries)
    return "REFUSE" if code else "PASS", code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate only from public test fixtures")
    args = parser.parse_args()
    path = ROOT / "vectors" / SUITE_NAME
    if args.write:
        path.write_text(json.dumps(build_suite(), indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    suite = json.loads(path.read_text(encoding="utf-8"))
    failures = []
    contracts: set[str] = set()
    for case in suite["cases"]:
        expected = case["expected_verdict"], case["expected_refusal"]
        try:
            result = execute_case(case, suite, contracts=contracts)
            if result != expected:
                failures.append((case["id"], result, expected))
        except AssertionError as exc:
            failures.append((case["id"], str(exc)[:300]))
    if contracts != set(OPERATIONS) - {"role"}:
        failures.append(("public ABI", "positive control missing"))
    for failure in failures:
        print(failure)
    print(f"core-authority-v2: {len(suite['cases'])} cases, {len(failures)} failures, {path.stat().st_size} bytes")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
