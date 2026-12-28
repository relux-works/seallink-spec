#!/usr/bin/env python3
"""Enumerate the bounded SealLink models and require named TLC counterexamples."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "formal" / "tla"
JDK = 21
URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar"
SHA256 = "660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8"

# Each fault changes one transition. The unmodified safety property must catch it.
MUTANTS = {
    "ControllerContinuity": {
        "RecoverEarly": "RecoveryRequiresControlBreak",
        "RetireHot": "RecoveryPolicyProtected",
        "ReplaceCold": "RecoveryPolicyProtected",
        "ForgetBreak": "ProofGapPreservesClosures",
    },
    "FencedJournal": {
        "ExtendExpired": "SessionExtensionStrictTime",
        "CreditTwice": "ReserveBeforeEffectAndConservation",
        "PublishLostCAS": "MigrationFenceAndDualStoreSafety",
        "SkipModule": "ModuleGateAppendOnly",
        "LeakProvisional": "AuthorizedRefusalDeltaOnly",
        "LoseFence": "SignedFenceRecoverable",
        "AcceptConflict": "ActivationRetrySemantics",
    },
    "LogHandover": {
        "MixFreezes": "IndependentFreezeIDsAndLineageScope",
        "FirstMatch": "IndependentFreezeIDsAndLineageScope",
        "FirstPublication": "IndependentFreezeIDsAndLineageScope",
        "MaskVeto": "IndependentVetoNoMasking",
        "FirstPacket": "CrossPacketOrderInvariance",
        "IgnoreActRevocation": "ActRevocationEnforced",
    },
    "GrantAffiliation": {
        "Reenroll": "AffiliationNonRevival",
        "OneSided": "BilateralAffiliationRequired",
        "ManagerUnion": "ManagedByIntersectionOnly",
        "TerminalSpent": "TerminalSingleUseReplay",
    },
}


# The shortest regression traces must reach the intended action, including
# activation after publication and retry after terminal settlement.
REGRESSION_PATHS = {
    "ForgetBreak": ("genesis", "roleBreak", "proofGap"),
    "LoseFence": ("sourceReserve", "stageMigration", "retain", "winFence", "sourceCrash"),
    "AcceptConflict": ("sourceReserve", "stageMigration", "retain", "winFence", "publish", "activate",
                       "conflictingActivate"),
    "IgnoreActRevocation": ("actRevoked",),
    "TerminalSpent": ("matching", "settle", "matching"),
}


# A guard name alone does not show that both sides of a boundary were exercised.
WITNESSES = {
    "ControllerContinuity": {
        "H115": {""}, "H125": {"", "CRED_ISSUER_CLOSED"}, "otherRole": {""},
        "recover": {"", "CONTROLLER_CONTINUITY_INVALID"}, "noConsent": {"CONTROLLER_PROOF_UNAVAILABLE"},
        "reuse": {"NAME_WRITER_UNVERIFIED"}, "renew": {""}, "hotRetire": {"WIRE_SIGNATURE"},
        "pin1": {"", "MANIFEST_ROLLBACK"}, "proofGap": {"CONTROLLER_PROOF_UNAVAILABLE"},
    },
    "FencedJournal": {
        "finishWAL": {"", "JOURNAL_FENCED"}, "sameRetry": {"UNCERTAIN"}, "duplicateFinal": {""},
        "lastSecond": {""}, "atExpiry": {"SESSION_INVALID"}, "replayAtExpiry": {"JOURNAL_LOST"},
        "loserPublish": {"SERVICE_MIGRATION_INVALID"}, "duplicateActivate": {""}, "publish": {""},
        "conflictingActivate": {"SERVICE_MIGRATION_INVALID"}, "sourceCrash": {""},
        "sourceBlocked": {"SERVICE_MIGRATION_INVALID"}, "disabled": {"ACTION_UNSUPPORTED"},
    },
    "LogHandover": {
        "past104": {""}, "after104": {"", "CRED_ISSUER_CLOSED"}, "past107": {"", "CRED_ISSUER_CLOSED"},
        "descendant": {"", "CRED_ISSUER_CLOSED"}, "otherLog": {""}, "targetVeto": {"ARTIFACT_POLICY_DENIED"},
        "actRevoked": {"LOG_ENTRY_REVOKED"},
        "equivocate": {"LOG_COMPROMISED"}, "anchorMiss": {"CHAIN_FRAME_INVALID"},
        "reinstate": {"", "SEAL_SPENT"}, "union": {"CRED_ISSUER_CLOSED"},
    },
    "GrantAffiliation": {
        "open": {"", "AFFILIATION_INVALID", "GRANT_CLOSED"}, "close": {""},
        "matching": {"", "INVOKE_REPLAY", "UNCERTAIN"}, "batch": {"GRANT_ROW_INVALID"},
        "unattributed": {"SEAL_UNAVAILABLE"}, "badFrame": {"CHAIN_FRAME_INVALID"},
        "boundary": {"SEAL_SPENT"}, "wrongLink": {"AFFILIATION_INVALID"}, "pair": {""},
    },
}


def options(description: str) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=description)
    p.add_argument("--tla2tools-jar", type=Path, help="Use only this offline jar, with the same mandatory digest")
    return p.parse_args()


def prepare(work: Path, offline: Path | None) -> Path:
    """Keep both downloaded and local bytes in a private snapshot until all runs finish."""
    java = shutil.which("java")
    if not java:
        raise RuntimeError(f"JDK {JDK} required")
    version = subprocess.run([java, "-version"], capture_output=True, text=True, check=True, timeout=15)
    text = version.stderr + version.stdout
    if not re.search(rf'\bversion "{JDK}(?:\.|")', text):
        raise RuntimeError(f"JDK {JDK} required, found {text.splitlines()[0]}")
    jar = work / "tla2tools.jar"
    with (offline.open("rb") if offline is not None else urlopen(URL, timeout=60)) as source:
        data = source.read(8 << 20)
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise RuntimeError("tla2tools.jar SHA-256 mismatch")
    jar.write_bytes(data)
    for name in MUTANTS:
        for extension in (".tla", ".cfg"):
            shutil.copyfile(MODELS / (name + extension), work / (name + extension))
    print(f"{text.splitlines()[0]} | TLC {SHA256}", flush=True)
    return jar


def tlc(jar: Path, model: str, config: str, failure: str = "") -> tuple[str, str]:
    """Use one-worker BFS. Failure runs must carry an actual invariant counterexample (exit 12)."""
    with tempfile.TemporaryDirectory(dir=jar.parent) as tmp:
        work = Path(tmp)
        command = ["java", "-XX:+UseParallelGC", "-Xmx1200m", f"-Djava.io.tmpdir={work}",
                   "-cp", str(jar), "tlc2.TLC", "-workers", "1", "-seed", "1", "-fp", "0",
                   "-noGenerateSpecTE", "-metadir", str(work / "states"), "-dump", str(work / "visited"),
                   "-config", config, model]
        env = dict(os.environ, LC_ALL="C", LANG="C")
        p = subprocess.run(command, cwd=jar.parent, env=env, text=True, encoding="utf-8", errors="replace",
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        report = p.stdout
        if failure:
            errors = re.findall(r"^Error: (.+)$", report, re.M)
            if (p.returncode != 12 or errors != [f"Invariant {failure} is violated.",
                                                "The behavior up to this point is:"]
                    or not re.search(r"^State 2:", report, re.M)):
                raise RuntimeError(f"{config}: no counterexample for {failure} (exit {p.returncode})\n{report[-3500:]}")
            return report, ""
        if (p.returncode != 0 or "Model checking completed. No error has been found." not in report
                or re.search(r"^Error:", report, re.M)):
            raise RuntimeError(f"{config}: model check failed (exit {p.returncode})\n{report[-3500:]}")
        return report, (work / "visited.dump").read_text(encoding="utf-8")


def statistics(report: str) -> tuple[int, int, int]:
    count = re.search(r"^([\d,]+) states generated, ([\d,]+) distinct states found, 0 states left on queue\.",
                      report, re.M)
    initial = re.search(r"Finished computing initial states: ([\d,]+) distinct states? generated", report)
    if not count or not initial:
        raise RuntimeError(f"No completed BFS statistics\n{report[-900:]}")
    generated, distinct, seeds = (int(n.replace(",", "")) for n in (*count.groups(), initial[1]))
    return distinct, generated - seeds, seeds


def check(jar: Path, name: str) -> None:
    config = (jar.parent / (name + ".cfg")).read_text()
    report, states = tlc(jar, name, name + ".cfg")
    distinct, transitions, seeds = statistics(report)
    depth = int(re.search(r"MaxDepth = (\d+)", config)[1])
    reached = {int(n) for n in re.findall(r"^/\\ depth = (\d+)$", states, re.M)}
    guards = set(re.findall(r'^/\\ guard = "([^"]+)"$', states, re.M)) - {"init"}
    required = set(" ".join(re.findall(r"^\\\* COVER (.+)$", config, re.M)).split())
    if (not required or required != guards or reached != set(range(depth + 1))
            or distinct != len(re.findall(r"^State \d+:", states, re.M))):
        raise RuntimeError(f"{name}: bounds/coverage mismatch, depths {reached}, "
                           f"missing {required - guards}, extra {guards - required}")
    outcomes = {guard: set() for guard in WITNESSES[name]}
    for state in re.split(r"^State [0-9]+:", states, flags=re.M)[1:]:
        guard = re.search(r'^/\\ guard = "([^"]+)"$', state, re.M)[1]
        if guard in outcomes:
            outcomes[guard].add(re.search(r'^/\\ code = "([^"]*)"$', state, re.M)[1])
    for guard, codes in WITNESSES[name].items():
        if not codes <= outcomes[guard]:
            raise RuntimeError(f"{name}/{guard}: unexercised outcomes {codes - outcomes[guard]}")
    print(f"{name} depth={depth} initial={seeds} distinct={distinct} transitions={transitions} "
          f"guards={len(guards)} {' '.join(sorted(guards))}", flush=True)
    if config.count('Fault = "none"') != 1:
        raise RuntimeError(f"{name}: ambiguous guard selector")
    for fault, invariant in MUTANTS[name].items():
        variant = name + "_" + fault + ".cfg"
        (jar.parent / variant).write_text(config.replace('Fault = "none"', f'Fault = "{fault}"'))
        error, _ = tlc(jar, name, variant, invariant)
        states = re.findall(r"^State (\d+):", error, re.M)
        if fault in REGRESSION_PATHS:
            path = re.findall(r'^/\\ guard = "([^"]+)"$', error, re.M)
            if tuple(path) != ("init", *REGRESSION_PATHS[fault]) or len(path) != len(states):
                raise RuntimeError(f"{name}/{fault}: unexpected counterexample path {path}")
        print(f"  REJECT {fault} -> {invariant} at transition {int(states[-1]) - 1}", flush=True)


def main() -> None:
    start = time.monotonic()
    args = options(__doc__)
    with tempfile.TemporaryDirectory(prefix="seallink-tlc-") as tmp:
        jar = prepare(Path(tmp).resolve(), args.tla2tools_jar)
        for name in MUTANTS:
            check(jar, name)
    print(f"PASS {len(MUTANTS)} models, {sum(map(len, MUTANTS.values()))} guard mutants rejected, "
          f"{time.monotonic() - start:.2f}s")


if __name__ == "__main__":
    main()
