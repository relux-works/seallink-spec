# Slice F — Live site & release supply-chain parity (draft.21)

*(Report from the slice-F auditor, saved by the lead. Observed 2026-12-05T06:37Z–07:15Z, ~560 requests. The lead addendum in §11 covers the draft.21 built-but-undeployed site artifact.)*

## 1. Scope & method
- **Read:** `tools/build_site.py`, `tools/build_bundle.py`, `deploy-site.yml`, and the README/CHANGELOG site claims.
- **Fetched:**
  - `gh` for the release API and downloads, cached in `/tmp/claude-1001/s/447856876254/scratchpad/dl-F/`;
  - `curl` for live fetches;
  - stdlib urllib as part of the UA matrix.
- **Re-run:** `live_parity_check.py` re-runs the parity, injection, UA, subtree and header checks and prints RESULT lines.

## 2. Draft.21 release & live site state
- **Release:** `v1.0.0-draft.21` was published 2026-12-05T07:01:58Z with `immutable: true`.
  - Each of the 4 assets' SHA-256 equals its API digest: `.md` `ead097d7…dca79`, `.html` `d28a4d60…605b5`, `.md.sha256` `f26ed1de…f9e`, `.html.sha256` `eb6c594d…815b`.
  - Each `.sha256` sidecar matches its bundle.
- **Bundle vs tree:** a bundle built from `git archive bd4e015` with `build_bundle.py` is byte-identical to the released `.md` (1,505,440 B; `--check`: 2 identical builds). All 26 schema/registry/chainview JSON files appear verbatim in the bundle.
- **Deploy (OP-01):** Release run 47484888327 concluded **failure**. Job 145587375803 "Deploy seallink.org to Cloudflare Pages" failed with wrangler `Authentication error [code: 10000]`.
- **Live state:** the site is still the draft.20 deployment (`/` references draft.20 47 times).
  - These return 404: `/releases/v1.0.0-draft.21/`, `/releases/v1.0.0-draft.21/seallink-spec-v1.0.0-draft.21.md`, `/releases/v1.0.0-draft.21/schemas/common.schema.json`.
  - So live draft.21 parity failed: 4 files compared, all 4 missing live (404).

## 3. Per-tag parity (GitHub Release asset vs live; 4 files per tag: .md, .md.sha256, .html, .html.sha256)
The live `.html` URL answers 308 to an extensionless path; bytes were taken after following the redirect.

| tag | compared | match | mismatch | missing |
|---|---|---|---|---|
| draft.1 | 2 (md-only release) | 0 | 0 | 2 live (404; tag not on site) |
| draft.2 | 2 (md-only release) | 2 | 0 | 0 |
| draft.3 … draft.7 (each) | 4 | 2 (md, md.sha256) | 2 (html, html.sha256) | 0 |
| draft.8 … draft.16 (each) | 4 | 4 | 0 | 0 |
| draft.17 | n/a | n/a | n/a | no GH Release; site serves its own 4 files (200) |
| draft.18 … draft.20 (each) | 4 | 4 | 0 | 0 |
| draft.21 | 4 | 0 | 0 | 4 live (404) |

- **Totals (tags 1–16, 18–20):** 66 file comparisons → 52 match, 10 mismatch, 4 missing live.
- **draft.17:** the site's `.md`/`.html` are self-consistent with their own sidecars, but there is no GitHub asset to compare against.
- **draft.3–7 `.html`:** sizes differ (e.g. draft.3: 693,268 B GH vs 696,494 B live). The live copy has a different `<title>` and extra `draft-banner`/`badge-warn` CSS, i.e. the site rebuilt it. The live sidecar matches the rebuilt HTML, not the GH sidecar.

## 4. Injection scan
- **Signatures searched:**
  - Cloudflare Web Analytics: `cf-beacon`, `beacon.min.js`, `static.cloudflareinsights.com`;
  - Email Obfuscation: `/cdn-cgi/l/email-protection`, `__cf_email__`, `data-cfemail`;
  - Rocket Loader markers;
  - any `/cdn-cgi/` reference.
- **Coverage:** 9 URLs × 2 UAs (curl default; Chrome UA + `Accept: text/html`), plus all 60 downloaded parity bodies (sum of all four counters).
- **Result:** zero hits everywhere.
- **Bytes:** draft.20/19/10 `.html` and draft.20 `.md` are byte-identical to the GH assets under both UAs. draft.3 `.html` differs (see §3). The draft.21 URLs return a 404 page, also with zero hits.

## 5. UA matrix (draft.20 `.md.sha256` URL)
| UA | status |
|---|---|
| curl default | 200 |
| python-requests/2.32.3 | 200 |
| Go-http-client/1.1 | 200 |
| reqwest/0.12.9 | 200 |
| curl/8.5.0 | 200 |
| Python-urllib/3.12 | 403 (body `error code: 1010`, `server: cloudflare`, `cf-ray` present, e.g. `a65137997bb36f14-CDG`) |
| urllib default (Python-urllib/3.14) | 403 (1010) |

- `cf-mitigated` was absent in every response.
- Error 1010 is a Cloudflare **Pages platform-level** browser-signature rule, not zone configuration. The consequence is that Python-urllib clients cannot fetch the site.

## 6. Subtrees
- **draft.21:** `schemas/`, `registry/` and `decisions/` are all 404 (not deployed). 24 JSON files in the tag's `schemas/`+`registry/` have no live counterpart.
- **draft.20 (stand-in):** the `/releases/v1.0.0-draft.20/` index links 25 JSON files, and all 25 match `git show v1.0.0-draft.20:<path>`. 0 JSON files in the tag's `schemas/`+`registry/` are left unlinked.
- **decisions:** `decisions/*.md` are not served at all. `/releases/v1.0.0-draft.20/decisions/README.md` and `ADR-002.md` return 404. Only a rendered `/decisions/` page exists (200).

## 7. Headers
- **Everywhere checked:**
  - `x-content-type-options: nosniff`;
  - strict CSP: `default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, `script-src` pinned to one hash;
  - `referrer-policy: no-referrer`, `access-control-allow-origin: *`.
- **Content types:** `.md` is `text/markdown`, schemas are `application/schema+json`, `.sha256` is `application/octet-stream`.
- **Caching:** `cache-control: public, max-age=0, must-revalidate` everywhere. ETag is present on `/releases/`, `robots.txt` and release assets, but absent on `/` and `/decisions/`.
- **HSTS:** none of the 11 sampled URLs sends `strict-transport-security`.

## 8. Findings
| ID | Severity | Title | Anchors |
|---|---|---|---|
| F-1 / OP-01 | ops (not protocol) | Deploy failed; draft.21 not live | job 145587375803 (run 47484888327); `README.md:5` |
| F-2 | MEDIUM | draft.3–draft.7 archived HTML on the live site is rebuilt, not verbatim | `CHANGELOG.md:33`, `tools/build_site.py:826` |
| F-3 | LOW | GitHub Release immutability not enabled on draft.1–draft.20 | `README.md:5`, `deploy-site.yml:3` |
| F-4 | LOW | `.html` bundle URL is a 308; no HSTS | observed headers |

- **F-1/OP-01:**
  - README at the tag says schemas are "published at `https://seallink.org/releases/v1.0.0-draft.21/schemas/`", but that URL is 404 because the Cloudflare token is rejected (`Authentication error [code: 10000]`).
  - Tag, release and site are out of step. The "deploy only after publish" ordering has no "deploy succeeded" feedback to the release.
  - **Fix:** repair the Cloudflare token, or make the README claim post-deploy.
- **F-2:**
  - `tools/build_site.py:826` and the CHANGELOG say archived bundles are preserved with "ZERO hash mutation", yet for draft.3–draft.7 the live `.html` + `.html.sha256` (10 files) differ from the GH Release assets.
  - Cause: the fallback path (`build_site.py` ~836–900) regenerates the HTML from the tag's `git archive` with the current renderer whenever no prebuilt asset is supplied.
  - **PoC:** `poc_archived_html_not_verbatim.py` → `RESULT: CONFIRMED`, with GH/live SHA-256 pairs for draft.3–7 (e.g. draft.3 `0dc35c8a41fb04b8` vs `08c07aefb61c83a2`).
  - **Fix:** always source archived assets from the GH Release, and fail the build if one is missing rather than rebuilding.
- **F-3:**
  - The API `immutable` field is `false` on all 19 older releases; only draft.21 is `true`.
  - README/workflow wording speaks of "immutable archived releases `v1.0.0-draft.2`–`v1.0.0-draft.20`", and draft.17 has no GH Release at all yet is served by the site.
  - **PoC:** `poc_release_not_immutable.py` → `RESULT: CONFIRMED`.
  - **Fix:** say "path-immutable by policy", or enable release immutability and republish.
- **F-4:**
  - The documented `.html` URL returns a 308 to the extensionless path, so a client that does not follow redirects (`curl -O`) hashes an empty body.
  - No HSTS on any sampled URL.
  - **Fix:** document the extensionless URL; enable HSTS on the zone.

## 9. Verified clean
- Zero Cloudflare injection, under both UAs.
- 52/66 archive comparisons byte-identical.
- Every `.sha256` sidecar matches its bundle.
- draft.20 subtree (25 JSON) byte-identical to the tag.
- draft.21 bundle reproducible from the tag.

## 10. Files
`live_parity_check.py`, `live_run.log`, `live_evidence.json`, `poc_archived_html_not_verbatim.py/.out`, `poc_release_not_immutable.py/.out`, `obs_time.txt`, `obs_time_end.txt`.

## 11. Lead addendum: the draft.21 BUILT site artifact (deploy never happened)
- **Source:** `gh run download 47484888327 -n seallink-site`, the output of build job 145586480339. Compared by `../lead/check_site_artifact_archives.py`; log in `../lead/check_site_artifact_archives.log`.
- **Method:** every archived `releases/<tag>/seallink-spec-<tag>.{md,html}{,.sha256}` in the artifact vs the GitHub Release asset. Each GH asset was first authenticated against the API `digest`.
- **Archive results:**
  - **72 MATCH**: every asset of draft.3–draft.16 and draft.18–draft.20. This includes draft.3–7 `.html`, so the D21-FIX-30 verbatim staging fixes F-2 once a deploy succeeds.
  - **2 DIFFER**: draft.2 `.md` + `.md.sha256`. The draft.2 GH Release has only the `.md` pair, and `build_site.py` (~831–844) uses prebuilt assets only when **all four** files exist; otherwise it regenerates `.md` and `.html` with the current generator. So the draft.21 builder would **regress** draft.2 `.md` parity, which today's live draft.20 deployment still has.
  - **4 NO-GH-RELEASE**: draft.17, always regenerated.
  - **2 NO-GH-ASSET**: draft.2 `.html` pair.
- **draft.21 JSON subtree** (`schemas/`, `registry/`, `conformance/schemas/`): 26/26 byte-identical to `git show bd4e015:<path>`.
- **decisions:** there is no `/releases/v1.0.0-draft.21/decisions/` subtree in the artifact. Only the rendered site-level `/decisions/` exists, with 39 entries (38 ADRs + README as HTML).
