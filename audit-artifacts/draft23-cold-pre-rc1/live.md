# Live publication evidence

The audit downloaded both standalone draft.23 bundles from GitHub and seallink.org, followed HTTPS redirects and compared the response bodies directly. Both were byte-identical. The downloads also matched the sizes and SHA-256 digests in GitHub release metadata. Both checksum sidecar files were identical at the two endpoints. The GitHub API identified published prerelease 471555220, tagged `v1.0.0-draft.23`, as immutable. It was published on 2026-12-06 at 21:32:09 UTC. The scripted comparisons ran from 22:08:13 to 22:08:39 UTC. [GitHub Release](https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.23) · [Site](https://seallink.org/)

| Draft.23 file | Bytes at each endpoint | SHA-256 |
| --- | ---: | --- |
| Markdown | 1,628,898 | `bc187f93ad610705a3bfa7ddee2d6b90c588f6d546d5b938ff2fa01d6da22b34` |
| HTML | 2,226,390 | `83e963fa95f91efcfbf1b7b0e289cebd311fa48362b7b29849225016dc114361` |

The live HTML contained no known Cloudflare Web Analytics or Email Obfuscation markers. The direct byte comparison also rules out any CDN-added markup in the sampled bundle. All 17 versioned schema IDs returned HTTP 200 and files identical to the pinned Git tree, including the two under `conformance/schemas/`. The detailed records include paths, response statuses, SHA-256 values and the marker list. [Live measurements](live-results.json)

## Historical archives

All 41 requested historical bundles returned HTTP 200 on the site. For draft.2 Markdown and both formats from draft.3 through draft.22, 39/41 matched downloaded GitHub release assets. Both draft.17 asset URLs returned 404 and the GitHub release API had no record for that tag. The public tag page itself returned 200. The two 404 response-body hashes in the measurements identify the error body only. [Release API](https://api.github.com/repos/relux-works/seallink-spec/releases/tags/v1.0.0-draft.17)

| Draft.17 format | Live bytes | SHA-256 shared by live and locally regenerated archive |
| --- | ---: | --- |
| Markdown | 1,157,165 | `30e81a23cba7a1a86d938e5212e6abb5511f5a8f3e1b09f66b5416e432b0ac55` |
| HTML | 1,602,942 | `1cb21d6d11abcb6c4b8a182191d88999fe77b96c36805fe8ccd0ff54ea03445f` |

Git verified the historical tag signature with the pinned checkout's `ALLOWED_SIGNERS`, resolving tag object `e25a1288a5bf06a0a748218124be81b9c9e71b2f` to commit `42cffe8ab9d2e207ffaab8b6b9e406068df43995`. Running the draft.23 publisher's `_extract_archived_release` with no staged historical assets reconstructed both files from that tagged data. Both matched the site. Historical GitHub-asset parity therefore has one documented distribution exception covering two files. [Archive](https://seallink.org/releases/v1.0.0-draft.17/)

## HTTP clients

Each row below covers four GETs in order. Columns are the site home page, the GitHub draft.23 release page, and the site's versioned Markdown and HTML. Separate curl requests exercised each of five user-agent headers at all four URLs. All 20 returned 200 and all ten bundle responses under those headers matched the release digests.

| Actual client | Home | GitHub | Markdown | HTML |
| --- | ---: | ---: | ---: | ---: |
| curl 8.7.1 | 200 | 200 | 200 | 200 |
| python-requests 2.34.2 | 200 | 200 | 200 | 200 |
| Go 1.25.5 net/http | 200 | 200 | 200 | 200 |
| reqwest 0.12.24 | 200 | 200 | 200 | 200 |
| Google Chrome 158, native Incognito window | 200 | 200 | 200 | 308 → 200 |

The isolated headless executables aborted before recording network activity. A subsequent native Chrome run used a new Incognito window with the Network panel recording and the HTTP cache disabled. Its document requests returned 200 on the home page, GitHub Release and Markdown. The HTML URL redirected with 308 to the extensionless URL on the same origin, which returned 200. A further native Go 1.25.14 run reproduced all four 200 responses. [Client observations](http-clients.json)

From the pinned repository root, rerun the public byte and header comparisons with the following command. Its aggregate exit status is 1 when any expected asset is absent, including the two historical draft.17 GitHub assets.

```sh
python3 audit-artifacts/draft23-cold-pre-rc1/check_live.py /tmp/seallink23-live-results.json
```
