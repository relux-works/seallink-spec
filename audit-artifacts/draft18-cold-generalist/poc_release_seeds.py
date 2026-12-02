#!/usr/bin/env python3
"""Regenerate official vectors in scratch under both seeds, compare all bytes and tracked fixtures."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version

ROOT = Path(__file__).resolve().parents[2]
SEEDS = (1, 42)
GENERATE = """
from pathlib import Path
import sys
sys.path.insert(0, str(Path.cwd() / 'tools'))
import gen_vectors
gen_vectors.VECTORS_DIR = Path(sys.argv[1])
raise SystemExit(gen_vectors.main())
"""


def generate(seed, scratch):
    output = Path(scratch) / str(seed)
    env = dict(os.environ, PYTHONHASHSEED=str(seed), PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run(
        [sys.executable, "-B", "-c", GENERATE, str(output)],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    return output


def summed(directory):
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(directory.glob("*.json"))
    }


def main():
    print(f"python={sys.version.split()[0]}, jsonschema={version('jsonschema')}", flush=True)
    with tempfile.TemporaryDirectory() as scratch, ThreadPoolExecutor(2) as pool:
        jobs = [pool.submit(generate, seed, scratch) for seed in SEEDS]
        generated = [summed(job.result()) for job in jobs]
    pinned = summed(ROOT / "vectors")
    for name in sorted(set(pinned) | set(generated[0]) | set(generated[1])):
        print(f"{name}  tracked={pinned.get(name)} seed1={generated[0].get(name)} seed42={generated[1].get(name)}")
    print("all_nine_byte_identical =", len(pinned) == 9 and pinned == generated[0] == generated[1])
    return 0 if len(pinned) == 9 and pinned == generated[0] == generated[1] else 1


if __name__ == "__main__":
    raise SystemExit(main())
