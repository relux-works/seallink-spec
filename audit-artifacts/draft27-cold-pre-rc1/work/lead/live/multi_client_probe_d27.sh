#!/bin/bash
# HTTP status + byte sha256 per client for key seallink.org URLs (after deploy)
T=v1.0.0-draft.27
URLS="https://seallink.org/ https://seallink.org/releases/$T/seallink-spec-$T.md https://seallink.org/releases/$T/seallink-spec-$T.html https://seallink.org/releases/$T/schemas/common.schema.json"
CH='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36'
for u in $URLS; do
  echo "curl         $(curl -sS -L --compressed -o /tmp/claude-1001/s/163982517416/scratchpad/p.b -w '%{http_code}' $u) $(sha256sum < /tmp/claude-1001/s/163982517416/scratchpad/p.b | cut -c1-16) $u"
  echo "curl-chromeUA $(curl -sS -L --compressed -A "$CH" -o /tmp/claude-1001/s/163982517416/scratchpad/p.b -w '%{http_code}' $u) $(sha256sum < /tmp/claude-1001/s/163982517416/scratchpad/p.b | cut -c1-16) $u"
  echo "node-fetch   $(node -e 'fetch(process.argv[1]).then(async r=>{const b=Buffer.from(await r.arrayBuffer());console.log(r.status, require("crypto").createHash("sha256").update(b).digest("hex").slice(0,16))})' $u) $u"
  echo "py-requests  $(/home/agent/seallink-spec-d27-cold-ced2a8-env/probes/reqvenv/bin/python -c 'import sys,requests,hashlib;r=requests.get(sys.argv[1]);print(r.status_code, hashlib.sha256(r.content).hexdigest()[:16])' $u) $u"
  echo "go-net/http  $(/home/agent/seallink-spec-d27-cold-ced2a8-env/probes/go-probe $u | awk '{print $1, substr($3,1,16)}') $u"
  echo "rust-reqwest $(/home/agent/seallink-spec-d27-cold-ced2a8-env/probes/rsclient/target/release/rs-probe $u | awk '{print $1, substr($3,1,16)}') $u"
done
