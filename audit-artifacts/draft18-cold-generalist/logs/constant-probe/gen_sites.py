import json, sys
from pathlib import Path
repo = Path(sys.argv[1])
# (target, file, line, needle-with-context, old-token, [new tokens], label)
P = [
 ("verifier","tools/seallink_verifier.py",1543,"lag_limit: int = 1","1",["0","2"],"LAG reading-node header lag bound (OQ-010)"),
 ("verifier","tools/seallink_verifier.py",1544,"future_bound_s: int = 600","600",["599","601"],"S header future-timestamp bound (OQ-011)"),
 ("verifier","tools/seallink_verifier.py",1545,"recency_k: int = 432","432",["431","433"],"K grant recent_block recency (OQ-012, decided)"),
 ("verifier","tools/seallink_verifier.py",1385,'"name_expiry_blocks": 36000',"36000",["35999","36001"],"mainnet name expiry"),
 ("verifier","tools/seallink_verifier.py",1386,'"voluntary_rebind_max_delay_blocks": 35000',"35000",["34999"],"0x13 max delay (mainnet)"),
 ("verifier","tools/seallink_verifier.py",1388,'"recency_window_blocks": 432',"432",["431","433"],"binding-profile recency window (mainnet)"),
 ("verifier","tools/seallink_verifier.py",1389,'"block_time_lag_slack_seconds": 7200',"7200",["7199","7201"],"block_time_lag_slack_seconds (mainnet)"),
 ("verifier","tools/seallink_verifier.py",1394,'"name_expiry_blocks": 30',"30",["29","31"],"regtest name expiry"),
 ("verifier","tools/seallink_verifier.py",2120,"cutoff = 3600 if risk_class == 1 else 5400","3600",["3599","3601"],"risk class 1 tip_age cutoff (OQ-013) site A"),
 ("verifier","tools/seallink_verifier.py",2120,"else 5400","5400",["5399","5401"],"risk class 2 tip_age cutoff (OQ-013) site A"),
 ("verifier","tools/seallink_verifier.py",2164,"cutoff = 3600 if risk_class == 1 else 5400","3600",["3599","3601"],"risk class 1 tip_age cutoff site B"),
 ("verifier","tools/seallink_verifier.py",2164,"else 5400","5400",["5399","5401"],"risk class 2 tip_age cutoff site B"),
 ("verifier","tools/seallink_verifier.py",12460,"decision_now + 3600","3600",["3599","3601"],"bearer session max lifetime 3600 s"),
 ("verifier","tools/seallink_verifier.py",4503,"max(144, ","144",["143","145"],"name_recovery min delay 144 (OQ-015)"),
 ("verifier","tools/seallink_verifier.py",5513,"max(144, ","144",["143","145"],"0x13 min delay 144"),
 ("verifier","tools/seallink_verifier.py",4513,"len(seen_binding_regs) == 257","257",["256","258"],"max_spend_hops 257 (binding walk)"),
 ("verifier","tools/seallink_verifier.py",9679,"recent_times[-11:]","11",["10","12"],"Tier-2 MTP(11) window"),
 ("verifier","tools/seallink_verifier.py",9666,"min(h_num + 1, 11)","11",["10","12"],"Tier-2 checkpoint recent_11_times length"),
 ("verifier","tools/seallink_verifier.py",9682,"current_time + 7200","7200",["7199","7201"],"Tier-2 header future bound 7200 s"),
 ("verifier","tools/seallink_verifier.py",2483,"max_bytes=520","520",["519","521"],"520-byte name value budget"),
 ("verifier","tools/seallink_verifier.py",4103,"> 259200","259200",["259199","259201"],"guardian approval max lifetime 72 h"),
 ("verifier","tools/seallink_verifier.py",6898,"> 259200","259200",["259199","259201"],"assent max lifetime 72 h"),
 ("ref","tools/seallink_ref.py",541,"if lex_depth > 16","16",["15","17"],"JCS lexical depth 16 (SPEC-01 Step 2)"),
 ("ref","tools/seallink_ref.py",310,"if next_depth > 16","16",["15","17"],"JCS encoder array depth 16 (encode-side; redundant with the tested parse-time check)"),
]
sites = []
for tgt, f, ln, needle, old, news, label in P:
    line = (repo / f).read_text(encoding="utf-8").splitlines()[ln - 1]
    assert line.count(needle) == 1, (f, ln, needle, line)
    base = line.index(needle)
    c0 = base + needle.index(old)
    assert line[c0:c0 + len(old)] == old
    for new in news:
        sites.append({"target": tgt, "file": f, "op": "constant", "line": ln, "c0": c0, "c1": c0 + len(old), "new": new,
                      "function": label, "code": f"{old}->{new}", "prev": line.strip()[:100], "text": line.strip()[:110], "label": label})
Path(sys.argv[2]).write_text(json.dumps(sites, indent=1))
print(len(sites), "sites")
