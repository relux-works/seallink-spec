#!/usr/bin/env python3
"""PoC (slice R, draft.25, LOW supply-chain hygiene): the production deploy job pins cloudflare/wrangler-action by SHA but
lets it download a FLOATING wrangler CLI (`npm i wrangler@4`) at run time, inside the only job that holds
CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID.

Anchors: .github/workflows/deploy-site.yml:259-264 (`uses: cloudflare/wrangler-action@953926a2… # v4.1.3` with
apiToken/accountId/command, no `wranglerVersion:` input); CHANGELOG.md:10 (D25-FIX-01 "bumped SHA-pinned GitHub Actions
across all workflows to Node.js 24-native releases"). Evidence of run-time behaviour: the real draft.25 CI job log
(lead ops `job_147683998515.txt`, 2026-12-09): `npx --no-install wrangler --version` fails, then `npm i wrangler@4`,
then `wrangler 4.172.1` deploys with the production token. The resolved CLI (and its postinstall dependencies esbuild /
workerd) is whatever npm serves for `wrangler@4` at deploy time - not covered by any pin, hash or review.

CONFIRMED if the workflow has no wranglerVersion pin AND the CI log shows a floating install that then ran the deploy.
Usage: poc_deploy_wrangler_unpinned.py [<checkout>] [<ci_job_log>]
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REPO = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/agent/seallink-spec-d25-cold-1fd89b-r")
LOG = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(
    "/home/agent/seallink-spec-d25-cold-1fd89b/audit-artifacts/draft25-cold-pre-rc1/work/lead/ops/job_147683998515.txt")
AUDITED = "93eb5971579f5acc0088fda1f06384f96fe53363"


def main() -> int:
    try:
        dep = subprocess.run(["git", "-C", str(REPO), "show", f"{AUDITED}:.github/workflows/deploy-site.yml"], capture_output=True, text=True, check=True).stdout
        lines = dep.split("\n")
        i = next(k for k, ln in enumerate(lines) if "cloudflare/wrangler-action@" in ln)
        step = []
        for ln in lines[i - 1:]:
            if step and re.match(r"\s{6}- name:", ln):
                break
            step.append(ln)
        print(f"deploy-site.yml:{i}-{i + len(step) - 1}:\n" + "\n".join(step))
        pinned_cli = "wranglerVersion" in dep
        print(f"wranglerVersion input present: {pinned_cli}")
        if not LOG.exists():
            print(f"RESULT: NOT-CONFIRMED -- CI log {LOG} not available")
            return 2
        log = LOG.read_text(encoding="utf-8", errors="replace")
        ev = [re.sub(r"^.*?Z ", "", ln) for ln in log.splitlines()
              if re.search(r"wrangler-action@|npm i wrangler|wrangler [0-9]+\.[0-9]+|npx canceled|Deployment complete|install-scripts", ln)]
        print("CI log evidence:\n  " + "\n  ".join(ev))
        floating = any(re.search(r"npm i wrangler@[0-9]+\s*$", e) for e in ev)
        resolved = next((m.group(1) for e in ev for m in [re.search(r"wrangler ([0-9]+\.[0-9]+\.[0-9]+)", e)] if m), None)
        deployed = any("Deployment complete" in e for e in ev)
        if not pinned_cli and floating and deployed:
            print(f"RESULT: CONFIRMED -- the secrets-bearing deploy job installs a floating `wrangler@4` (resolved {resolved} on 2026-12-09) "
                  "and deploys with it; only the action wrapper is SHA-pinned")
            return 0
        print(f"RESULT: NOT-CONFIRMED -- pinned_cli={pinned_cli} floating={floating} deployed={deployed}")
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED -- PoC error: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
