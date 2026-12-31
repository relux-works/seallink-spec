"""Reviewed inputs, independent of the containing candidate commit and generated report."""

from pathlib import Path

from joint_common import ROOT, digest, require, sha

A = dict(
    commit="a51546424ccb0d9b9d6c476742d6df0501b51e75",
    tree="f192b2c3ed4b23bbc6556525ef61021d73bb1165",
    trust_sha256="302169bc05764fbddeb6fb46d739ed0f15b875058070642b3c8f4247d952585a",
    normative_tree_sha256="2dbf7eabc62bd377b33a1bd104ac115d504ea55cfd2037c52e993652bc8e25af",
    normative_content_sha256="d9276a335d9d872fdde56c26661d17212b7e73b166277c58a43a36bb908ba9b8",
    vectors_tree_sha256="7e763a98b30f8ba20d84000459905e1ab76f61bff994627db4c3cb058ab9f064",
    canonical_ndjson_sha256="e4eb798d9f8a693db3a117116aee0719f9ba843a109048032f805d20a5d259cb",
    rows=7401,
    live_traces_sha256="f0d0d483401b9b8b73e90a0c927c4a91ff01ec8b56f93b9764323848eca86e49",
    p2a_tree="2e513a722d7f0cd900a13aece0f31289349f2a5b",
    pull_request=21,
    ci=[52743458315, 52796843520],
)
INITIAL_B = dict(
    commit="4ca0e67c65b5df75052db061d96f003fcc83240e",
    tree="f76df7cdcea026870030174236faa32bf17b92b7",
    trust_sha256="3ed9bb7ffec104d6871308b6fe03e659727ff8542426f6d31c81f53908c29ca0",
    normative_tree_sha256="ab38bcc3847d2f17bb2cf5538ec5b0040a7322c970e3dceef4d0b6e464aff7e7",
    vectors_tree_sha256="b6a9ca8bf174d93ee00e261f092df15065f1ba4c394bc64fc2df5cb41c68a8ea",
    transcripts={
        "all": [7294, "d7424ab7d92fe905b69d3b6f6e5783dbb0f7130cc44adeef850e9e37f57177b1"],
        "core-store": [2742, "0319bd234ecf7012728f6b9398b06e49d54e1cd48b2db7cf21001cff6405ffeb"],
        "core-launch": [3916, "ff498c117596959360b23a639834dc00b934cc03e5f0295b24fed826390a98aa"],
    },
    pull_request=237,
    ci=[52748221805],
)
# Owner-approved option 1, Curator PR #238. Never choose a newer local HEAD.
B = dict(
    commit="ed0834c6c58d6f140b2baac771c4b03b79fa947f",
    tree="92a21a6fcd763cec5f422923f4d815d8de5c1072",
    trust_sha256=INITIAL_B["trust_sha256"],
    normative_tree_sha256="6a7629441bd8c898ed8464ece2cf33122a46862fb2b871cc1c5534830e3126bf",
    vectors_tree_sha256="a73b0b7b1fe9a48189a3481943a9c40b1ceffd3fb1f85329ac30718f731ac1ab",
    transcripts={
        "all": [7294, "5274c0a5266cded5cdd756fe65dd706f18fd2b95b464c6418c99266a13c06868"],
        "core-store": [2742, "0319bd234ecf7012728f6b9398b06e49d54e1cd48b2db7cf21001cff6405ffeb"],
        "core-launch": [3916, "ff498c117596959360b23a639834dc00b934cc03e5f0295b24fed826390a98aa"],
    },
    pull_request=238,
    ci=[52936484723, 52939551254],
    review=dict(
        source="https://github.com/relux-works/curator-spec/pull/238/files",
        scope="SealLink input review of the signed successor and its five-file diff",
        result="Verified component projection, unchanged signature checks and pure signer allowlist",
        changed_transcript_case="d14b-p2-d-ssh-mldsa44-ed25519-valid",
    ),
)

C = dict(
    module="relux.works/f7-recovery-reconciler",
    commit="e24802dc33a8ea5ca949970b7af77946a3a62b2e",
    tree="553f49c18ca072f541c5c24f189f38a06ea3f4b9",
    signer_fingerprint="SHA256:rE/sRlfdFt/vT5y5yukDCsq4aFtC48pbWsq9z4hm8MA",
    binary_sha256="8e54d4928c8e1a29a810fd0267247f21db461601d3d0bd89000493b63667a92f",
    binary_bytes=4430002,
    go="go1.25.5",
    GOARCH="arm64",
    GOOS="darwin",
    GOARM64="v8.0",
    CGO_ENABLED="1",
    bundle_sha256="8c9fb71d1e5940d77f82c3d6cd2027615e040dafb9b265f0476ff4b7d7e31bb1",
    delivery_sha256="e3bcb021d4b829e47ddc7392bc34d206e5577cdbe50cefb111e67621af632264",
)
TOOLS = dict(
    tlc_version="1.8.0",
    java=21,
    go=C["go"],
    trimpath=True,
    tlc_sha256="660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8",
    tlc_archive_sha256="a074d8f06b60a3708398c858e291451d8f02b911610e6f8f5b7a3c2432638e67",
    artifact_id=18260570344,
    run_id=52796843520,
    openssl_source_sha256="b28c91532a8b65a1f983b4c28b7488174e4a01008e29ce8e69bd789f28bc2a89",
    requirements_sha256="36bcbcbc77776a7b9781dfdc6a755d59432390e17b3b83788c329a1751030209",
)
FIXED = {
    "tools/requirements-ci.txt": TOOLS["requirements_sha256"],
    "conformance/joint-interop-v2-prereq.json": "f3c22f36be4eb761339559a7ace3d22b38c91f90632730b6002fdec9d2a6598e",
    "conformance/joint-interop-v2-signer.json": "d5eaeed4fc4da1dccfe0f86120adda95e4bb98e67fdd03b9b16cce1b7da71f08",
    "conformance/joint-interop-v2-evidence.json": "97348b97a69a1a801d3172ce01b68287c754d80c69df5c9843329a23823598e9",
    "vectors/curator-interop-v2.json": "53b3dc0b2769bb528b90c0e190bfd3433d2c9f5391f35424fdf85eba17d9a656",
    "conformance/traces-regtest/observed-traces.json": A["live_traces_sha256"],
    "conformance/traces-regtest/trace-07-tier2-spv-fixture.json": "286dcf6c232ed3bfdda3491f4adf46c3a85ada087914f51c18469337d974d8cd",
}
GUIDE = "guides/GUIDE-03-curator-v2-interop.md"
ATTACHMENT = "5486c510fa15ba74ff941add9413447c0b9caef6cf1c52e29491d96db29d5785"
BRIEF = "7cac6ef7b3d4062216b10f7597f6dc7a943fb1607c10bc573942fd74840e4cf0"
ACK = "08f9fea67157f732b2b21938c19303f8f3c64cba32d2aabac2d90f70f5620d77"
ORACLE_SHA = "79a970e6f8654746b0fd02136fbaf8217a63cf4f20acf738ae1527f80fe4a018"

# Operator configuration. The two single-key fixtures share an issuer name.
ISSUER_POLICIES = {
    "ml-dsa-65": "c3b9dc83f59568999778376e46496b44e3750688867350b47c45ada3e20aadee",
    "slh-dsa-sha2-192s": "851ff75dd54de28a2d37dd961567908bc692558fc23f9936b48b4c249a486585",
    "ml-dsa-65-2-of-3": "cb36d8774545bf98cf9dd8fbae9ecec6a92c66f8d4ad14cca2243ad045734ed0",
    "trace11": "442409bc3423a08327d8adbef2a2b3bebee89334006d6d227d628773007f962f",
}


def suite_issuer(case):
    if case.startswith("A1-slh-dsa-sha2-192s-"):
        return ISSUER_POLICIES["slh-dsa-sha2-192s"]
    if case.startswith("A3-"):
        return ISSUER_POLICIES["ml-dsa-65-2-of-3"]
    return ISSUER_POLICIES["ml-dsa-65"]


def harness(root: Path = ROOT):
    sources = [root / "tools/run_joint_interop_qualification.py", *sorted((root / "tools").glob("joint_*"))]
    require(all(p.is_file() and not p.is_symlink() for p in sources), "non-regular harness source")
    result = {p.relative_to(root).as_posix(): sha(p.read_bytes()) for p in sources}
    require(result.get("tools/joint_suite16.tsv") == ORACLE_SHA, "independent oracle drift")
    return result


def inputs(root: Path = ROOT):
    return dict(
        seallink=A,
        curator=B,
        f7=C,
        toolchain=TOOLS,
        toolchain_sha256=digest(TOOLS),
        brief_sha256=BRIEF,
        curator_ack_sha256=ACK,
        release_issuer_policies=ISSUER_POLICIES,
        harness_sha256=harness(root),
        protected_sha256=FIXED,
        joint_adrs_sha256=ATTACHMENT,
    )
