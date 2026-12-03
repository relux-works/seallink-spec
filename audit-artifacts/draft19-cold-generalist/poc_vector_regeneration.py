#!/usr/bin/env python3
"""Regenerate both seeds in a disposable copy of the exact tag. The real checkout is read-only."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
base = "fe8cc226fa1f4105bb15206e7299936c70227b0c"
with tempfile.TemporaryDirectory() as td:
    dest = Path(td)
    work = dest / "work"
    work.mkdir()
    with tempfile.TemporaryFile() as arc:
        subprocess.run(["git","archive",base],cwd=root,stdout=arc,check=True)
        arc.seek(0)
        subprocess.run(["tar","-xf","-","-C",str(work)],stdin=arc,check=True)
    env = dict(os.environ, HOME=str(dest), USERPROFILE=str(dest), XDG_CACHE_HOME=str(dest), XDG_CONFIG_HOME=str(dest), TMPDIR=str(dest), TEMP=str(dest), TMP=str(dest), PYTHONDONTWRITEBYTECODE="1")
    for k in ("PYTHONPATH","PYTHONHOME","SEALLINK_ROOT"):
        env.pop(k,None)
    def hashes():
        return {p.name:hashlib.sha256(p.read_bytes()).digest() for p in (work/"vectors").glob("*.json")}
    base_hashes = hashes()
    assert len(base_hashes) == 9
    for seed in ("1","42"):
        subprocess.run([sys.executable,"tools/gen_vectors.py"],cwd=work,env=dict(env,PYTHONHASHSEED=seed),stdout=subprocess.DEVNULL,check=True)
        assert hashes()==base_hashes, f"seed {seed} differs from tag"
        print(f"seed {seed}: 9/9 generated suite digests match archived tag bytes",flush=True)
