//! Derive the §4.1 digests from a checked-out normative corpus. Four arguments
//! additionally produce the unsigned JCS payload for the qualified Rust run.
//! --live-stdin streams the separately authorized trace bytes into SHA-256.
use seallink_cleanroom::primitives::jcs;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

type Result<T> = std::result::Result<T, String>;
const TAG: &str = "v1.0.0-draft.27";
const RAW: &str = "ce9c37ab6bc90f597c042d073a2fdc18b2ee594d6ae0c20c7117cc99046e8952";
const CONTENT: &str = "e51e52c2d5f5dd1d3ab6a0409ea3b6b722d01c6487cbaa08128a9bcce4d03c9b";
const VECTOR_TREE: &str = "9a9ddc788cf9f140ffa35f174304193366d29dc155d579f0889feba3c08f0249";
const LIVE: &str = "94844fc7c4695f466a0d3a970ae60f012d308ba30c843b76ee847d6b29172ddc";
const TOTAL_CASES: usize = 4584;
const ROWS: &str = "78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194";
const RELEASES: &str = "https://seallink.org/releases/";
const NORMATIVE: [&str; 41] = [
    "CONFORMANCE.md",
    "OPEN-QUESTIONS.md",
    "conformance/schemas/chainview.schema.json",
    "conformance/schemas/independent-verification.schema.json",
    "profiles/PROFILE-agent-v1.md",
    "profiles/PROFILE-artifact-v1.md",
    "profiles/PROFILE-mail-v1.md",
    "registry/actions.json",
    "registry/artifact-schemes.json",
    "registry/constraints.json",
    "registry/crypto-algorithms.json",
    "registry/key-roles.json",
    "registry/locator-schemes.json",
    "registry/object-types.json",
    "registry/opreturn-actions.json",
    "registry/refusal-codes.json",
    "registry/service-types.json",
    "schemas/card.schema.json",
    "schemas/common.schema.json",
    "schemas/contract.schema.json",
    "schemas/credential.schema.json",
    "schemas/grant.schema.json",
    "schemas/guardian.schema.json",
    "schemas/invocation.schema.json",
    "schemas/log.schema.json",
    "schemas/manifest.schema.json",
    "schemas/name-value.schema.json",
    "schemas/origin.schema.json",
    "schemas/profile-agent.schema.json",
    "schemas/profile-artifact.schema.json",
    "schemas/profile-mail.schema.json",
    "schemas/runner-contract.schema.json",
    "spec/SPEC-00-architecture.md",
    "spec/SPEC-01-wire-and-crypto.md",
    "spec/SPEC-02-ledger-and-names.md",
    "spec/SPEC-03-identity-and-custody.md",
    "spec/SPEC-04-origin-and-guardianship.md",
    "spec/SPEC-05-contracts-and-credentials.md",
    "spec/SPEC-06-grants-and-delegation.md",
    "spec/SPEC-07-services-and-portability.md",
    "vectors/RUNNERS.md",
];
const VECTORS: [&str; 11] = [
    "vectors/constraints-and-schemas.json",
    "vectors/ledger-scripts-and-opreturn.json",
    "vectors/refusal-coverage-matrix.json",
    "vectors/security-conformance-01-wire-identity-origin.json",
    "vectors/security-conformance-02-logs-contracts-spv.json",
    "vectors/security-conformance-03-grants-sessions-modules.json",
    "vectors/trace-01-mail-offline-revoke.json",
    "vectors/trace-02-guardian-succession-assent.json",
    "vectors/trace-03-delegation-pool-single-use.json",
    "vectors/trace-04-agent-guardian-intake.json",
    "vectors/wire-jcs-and-hashes.json",
];

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn check_dir(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .is_dir()
    {
        Ok(())
    } else {
        Err(format!("not a regular directory: {}", path.display()))
    }
}

fn read_file(root: &Path, rel: &str) -> Result<Vec<u8>> {
    let mut at = root.to_path_buf();
    for name in Path::new(rel).parent().unwrap().components() {
        at.push(name);
        check_dir(&at)?;
    }
    let path = root.join(rel);
    let meta = fs::symlink_metadata(&path).map_err(|e| format!("{rel}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{rel}: expected a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 != 0 {
            return Err(format!("{rel}: executable mode"));
        }
    }
    fs::read(path).map_err(|e| format!("{rel}: {e}"))
}

fn check_inventory(root: &Path) -> Result<()> {
    // Directory entries outside the listed release file classes are informative.
    for (dir, start, end) in [
        ("spec", "SPEC-", ".md"),
        ("profiles", "PROFILE-", ".md"),
        ("registry", "", ".json"),
        ("schemas", "", ".schema.json"),
        ("conformance/schemas", "", ".schema.json"),
        ("vectors", "", ".json"),
    ] {
        let dirpath = root.join(dir);
        check_dir(&dirpath)?;
        let mut found = BTreeSet::new();
        for entry in fs::read_dir(dirpath).map_err(|e| e.to_string())? {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            let name = name
                .to_str()
                .ok_or("non-UTF-8 filename in release inventory")?;
            if name.starts_with(start) && name.ends_with(end) {
                found.insert(format!("{dir}/{name}"));
            }
        }
        let expected: BTreeSet<_> = NORMATIVE
            .iter()
            .chain(&VECTORS)
            .filter(|p| {
                p.rsplit_once('/')
                    .is_some_and(|(d, n)| d == dir && n.starts_with(start) && n.ends_with(end))
            })
            .map(|p| p.to_string())
            .collect();
        if found != expected {
            return Err(format!(
                "unexpected {dir} inventory: {:?}",
                found.symmetric_difference(&expected).collect::<Vec<_>>()
            ));
        }
    }
    Ok(())
}

fn markdown(text: &str, bare: &str, runners: bool) -> Result<String> {
    let header = format!("- **Version:** `{bare}`");
    let mut out = String::with_capacity(text.len());
    let mut count = 0;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let body = line.strip_suffix('\n').unwrap_or(line);
        if body == header {
            out.push_str("- **Version:** `<RELEASE_VERSION>`");
            count += 1;
        } else if runners && i == 0 {
            let code_suffix = format!("(`v{bare}`)");
            if let Some(start) = body.strip_suffix(&code_suffix) {
                out.push_str(start);
                out.push_str("(`<RELEASE_TAG>`)");
            } else {
                return Err("RUNNERS heading missing release tag".into());
            }
        } else {
            out.push_str(body);
        }
        if line.ends_with('\n') {
            out.push('\n');
        }
    }
    if count != 1 {
        return Err(format!("expected one version header, found {count}"));
    }
    Ok(out)
}

// Lex only after validating JSON. Retain byte spans of string tokens so modifying
// release metadata leaves all other bytes, including whitespace, untouched.
fn end_string(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while bytes[i] != b'"' {
        if bytes[i] == b'\\' {
            i += 1;
        }
        i += 1;
    }
    i + 1
}
fn nonspace(bytes: &[u8], mut i: usize) -> usize {
    while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}
fn normalize_json(text: &str, rel: &str, tag: &str, bare: &str) -> Result<String> {
    serde_json::from_str::<Value>(text).map_err(|e| e.to_string())?;
    let registry = rel.starts_with("registry/");
    let conformance_schema = rel.starts_with("conformance/schemas/");
    let root_key = if registry { "version" } else { "$id" };
    let root_value = if registry {
        bare.to_owned()
    } else {
        format!("{RELEASES}{tag}/{rel}")
    };
    let new_root = if registry {
        "<RELEASE_VERSION>".to_owned()
    } else {
        format!("{RELEASES}<RELEASE_TAG>/{rel}")
    };
    let tag_prefix = format!("{RELEASES}{tag}/schemas/");
    let bytes = text.as_bytes();
    let (mut i, mut depth, mut count, mut refs) = (0, 0, 0, 0);
    let mut patches = vec![];
    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
            }
            b'"' => {
                let key_start = i;
                i = end_string(bytes, i);
                let colon = nonspace(bytes, i);
                if bytes.get(colon) != Some(&b':') {
                    continue;
                }
                let key: String =
                    serde_json::from_str(&text[key_start..i]).map_err(|e| e.to_string())?;
                let is_root = depth == 1 && key == root_key;
                if !is_root && !(conformance_schema && key == "$ref") {
                    continue;
                }
                let start = nonspace(bytes, colon + 1);
                if bytes[start] != b'"' {
                    return Err(format!("{key} must be a string"));
                }
                i = end_string(bytes, start);
                let value = &text[start + 1..i - 1];
                if value.contains('\\')
                    || text[key_start + 1..end_string(bytes, key_start) - 1].contains('\\')
                {
                    return Err(format!("escaped release metadata in {key}"));
                }
                if !is_root {
                    if let Some(suffix) = value.strip_prefix(&tag_prefix) {
                        patches.push((
                            start + 1,
                            i - 1,
                            format!("{RELEASES}<RELEASE_TAG>/schemas/{suffix}"),
                        ));
                        refs += 1;
                    }
                    continue;
                }
                if value != root_value {
                    return Err(format!("incorrect {root_key} in {rel}"));
                }
                patches.push((start + 1, i - 1, new_root.clone()));
                count += 1;
            }
            _ => i += 1,
        }
    }
    if count != 1 {
        return Err(format!("expected one root {root_key}, found {count}"));
    }
    if conformance_schema && refs == 0 {
        return Err(format!("missing release schema references in {rel}"));
    }
    let mut out = text.to_owned();
    for (start, end, new) in patches.into_iter().rev() {
        out.replace_range(start..end, &new);
    }
    serde_json::from_str::<Value>(&out).map_err(|e| e.to_string())?;
    Ok(out)
}

fn normalize(rel: &str, data: &[u8], tag: &str) -> Result<String> {
    let bare = tag
        .strip_prefix('v')
        .filter(|s| !s.is_empty())
        .ok_or("expected v-prefixed release tag")?;
    let text = std::str::from_utf8(data).map_err(|e| format!("{rel}: {e}"))?;
    if rel.ends_with(".md") {
        markdown(text, bare, rel == "vectors/RUNNERS.md")
    } else {
        normalize_json(text, rel, tag, bare)
    }
}

fn frame<'a>(rows: impl IntoIterator<Item = (&'a str, String)>) -> String {
    let mut rows: Vec<_> = rows.into_iter().collect();
    rows.sort_unstable_by_key(|r| r.0);
    let mut tree = Sha256::new();
    for (rel, digest) in rows {
        tree.update(rel.as_bytes());
        tree.update(b":");
        tree.update(digest.as_bytes());
        tree.update(b"\n");
    }
    hex::encode(tree.finalize())
}

fn live_trace(checksums: &[u8]) -> Result<String> {
    let mut matched = std::str::from_utf8(checksums)
        .map_err(|e| e.to_string())?
        .lines()
        .filter_map(|line| line.strip_suffix("  observed-traces.json"));
    let hash = matched.next().ok_or("no observed-traces.json checksum")?;
    if matched.next().is_some()
        || hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("duplicate or malformed observed-traces.json checksum".into());
    }
    Ok(hash.into())
}

fn checked_trace_hash(mut reader: impl Read, manifest_digest: &str) -> Result<String> {
    let mut hash = Sha256::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => hash.update(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    let digest = hex::encode(hash.finalize());
    if digest != manifest_digest {
        return Err(format!(
            "streamed live trace SHA-256 {digest} differs from SHA256SUMS"
        ));
    }
    Ok(digest)
}

fn compute(root: &Path, tag: &str) -> Result<Value> {
    check_dir(root)?;
    check_dir(&root.join("conformance"))?;
    check_inventory(root)?;
    let (mut raw, mut normalized, mut vectors) = (vec![], vec![], vec![]);
    for rel in NORMATIVE {
        let bytes = read_file(root, rel)?;
        raw.push((rel, sha(&bytes)));
        normalized.push((
            rel,
            sha(normalize(rel, &bytes, tag)
                .map_err(|e| format!("{rel}: {e}"))?
                .as_bytes()),
        ));
    }
    for rel in VECTORS {
        vectors.push((rel, sha(&read_file(root, rel)?)));
    }
    let floor: Value = serde_json::from_slice(&read_file(root, "conformance/floor.json")?)
        .map_err(|e| e.to_string())?;
    let manifest: Value = serde_json::from_slice(&read_file(
        root,
        "conformance/schemas/independent-verification.schema.json",
    )?)
    .map_err(|e| e.to_string())?;
    let suite_names: Vec<_> = VECTORS
        .iter()
        .map(|rel| rel.trim_start_matches("vectors/"))
        .collect();
    if floor["required_vector_suites"] != json!(suite_names)
        || manifest["$defs"]["VectorSuiteDigests"]["required"] != json!(suite_names)
    {
        return Err(
            "suite list differs between the pinned corpus, floor, or verification schema".into(),
        );
    }
    let result = json!({"normative_tree_sha256":frame(raw), "normative_content_sha256":frame(normalized),
        "vectors_tree_sha256":frame(vectors), "live_traces_sha256":live_trace(&read_file(root,"conformance/traces-regtest/SHA256SUMS")?)?});
    Ok(result)
}

fn required_digests() -> Value {
    json!({"normative_tree_sha256":RAW, "normative_content_sha256":CONTENT, "vectors_tree_sha256":VECTOR_TREE, "live_traces_sha256":LIVE})
}

// The detached payload has no standalone $def. Check its 11 properties against
// the field definitions of the manifest and implementation entry (§4.1).
fn validate_fields(root: &Path, payload: &Value, diagnostic_failure: bool) -> Result<()> {
    let manifest: Value = serde_json::from_slice(&read_file(
        root,
        "conformance/schemas/independent-verification.schema.json",
    )?)
    .map_err(|e| e.to_string())?;
    let common: Value = serde_json::from_slice(&read_file(root, "schemas/common.schema.json")?)
        .map_err(|e| e.to_string())?;
    let record = &manifest["$defs"]["ImplementerAttestation"]["properties"];
    let top = &manifest["$defs"]["IndependentVerificationManifest"]["properties"];
    let keys = [
        "canonical_ndjson_sha256",
        "language",
        "live_traces_sha256",
        "normative_content_sha256",
        "normative_tree_sha256",
        "repo_commit",
        "status",
        "tag",
        "toolchain",
        "total_cases",
        "vectors_tree_sha256",
    ];
    if payload.as_object().map(|x| x.len()) != Some(keys.len()) {
        return Err("unexpected payload field count".into());
    }
    for key in keys {
        // Only the non-signable diagnostic can carry "fail".
        if key == "status" && diagnostic_failure && payload[key] == "fail" {
            continue;
        }
        let mut rule = record
            .get(key)
            .or_else(|| top.get(key))
            .ok_or_else(|| format!("missing schema field {key}"))?;
        if let Some(reference) = rule.get("$ref").and_then(Value::as_str) {
            let (uri, pointer) = reference.split_once('#').ok_or("invalid schema ref")?;
            let resource = if uri.is_empty() {
                &manifest
            } else if Some(uri) == common["$id"].as_str() {
                &common
            } else {
                return Err("unexpected schema resource".into());
            };
            rule = resource
                .pointer(pointer)
                .ok_or("unresolved schema pointer")?;
        }
        if !jsonschema::is_valid(rule, &payload[key]) {
            return Err(format!("invalid payload field {key}"));
        }
    }
    Ok(())
}
fn toolchain() -> Result<String> {
    let out = Command::new("rustc")
        .arg("-vV")
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("rustc -vV failed".into());
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|e| e.to_string())?;
    let host = text
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .ok_or("no rustc host triple")?;
    Ok(format!(
        "{} {}",
        text.lines().next().ok_or("no rustc version")?,
        host
    ))
}

fn summarize_rows(root: &Path, bytes: &[u8]) -> Result<(usize, usize)> {
    let schema: Value =
        serde_json::from_slice(&read_file(root, "schemas/runner-contract.schema.json")?)
            .map_err(|e| e.to_string())?;
    let row_schema = jsonschema::validator_for(&schema["$defs"]["CanonicalNdjsonRow"])
        .map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut ids = BTreeSet::new();
    let mut last_suite = String::new();
    let mut failures = 0;
    for line in text.split_inclusive('\n') {
        let raw = line.strip_suffix('\n').ok_or("unterminated NDJSON row")?;
        let row: Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        if !row_schema.is_valid(&row) || jcs(&row) != raw.as_bytes() {
            return Err("invalid or noncanonical NDJSON row".into());
        }
        let suite = row["suite"].as_str().unwrap();
        if suite < last_suite.as_str()
            || !ids.insert((suite.to_owned(), row["id"].as_str().unwrap().to_owned()))
        {
            return Err("duplicate row or unordered suite".into());
        }
        last_suite = suite.to_owned();
        failures += usize::from(row["ok"] == false);
    }
    Ok((ids.len(), failures))
}

fn outcome(count: usize, failures: usize, digest: &str, diagnostic: bool) -> Result<&'static str> {
    if count != TOTAL_CASES {
        return Err(format!("incomplete NDJSON: {count}/{TOTAL_CASES} rows"));
    }
    if failures == 0 && digest == ROWS {
        return Ok("pass");
    }
    if diagnostic {
        return Ok("fail");
    }
    Err(format!(
        "unqualified NDJSON: {failures} mismatched rows; SHA-256 {digest}"
    ))
}

fn run() -> Result<()> {
    let all_args: Vec<_> = env::args().skip(1).collect();
    let diagnostic = all_args.first().is_some_and(|s| s == "--diagnostic");
    let args = &all_args[usize::from(diagnostic)..];
    let live_stdin = args.first().is_some_and(|s| s == "--live-stdin");
    let args = &args[usize::from(live_stdin)..];
    if !matches!(args.len(), 2 | 4) || (diagnostic && args.len() != 4) {
        return Err(
            "usage: attestation [--diagnostic] [--live-stdin] REPO_ROOT TAG [OUT_NDJSON IMPLEMENTATION_COMMIT]"
                .into(),
        );
    }
    let root = PathBuf::from(&args[0]);
    let tag = &args[1];
    if tag != TAG {
        return Err(format!("this runner qualifies {TAG}"));
    }
    let mut info = compute(&root, tag)?;
    if live_stdin {
        let manifest_digest = info["live_traces_sha256"]
            .as_str()
            .ok_or("invalid live trace manifest digest")?;
        info["live_traces_sha256"] =
            json!(checked_trace_hash(io::stdin().lock(), manifest_digest)?);
    }
    if info != required_digests() {
        return Err(format!(
            "computed release digests differ from {tag} pins: {info}"
        ));
    }
    if args.len() == 4 {
        let bytes = fs::read(&args[2]).map_err(|e| e.to_string())?;
        let digest = sha(&bytes);
        let (count, failures) = summarize_rows(&root, &bytes)?;
        let status = outcome(count, failures, &digest, diagnostic)?;
        info["canonical_ndjson_sha256"] = json!(digest);
        info["language"] = json!("rust");
        info["repo_commit"] = json!(args[3]);
        info["status"] = json!(status);
        info["tag"] = json!(tag);
        info["toolchain"] = json!(toolchain()?);
        info["total_cases"] = json!(count);
        validate_fields(&root, &info, status == "fail")?;
    }
    let mut output = jcs(&info);
    output.push(b'\n');
    io::stdout()
        .lock()
        .write_all(&output)
        .map_err(|e| e.to_string())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worked_mini_golden() {
        let tag = "v0.0.0-example.1";
        let schema=b"{\"$id\":\"https://seallink.org/releases/v0.0.0-example.1/schemas/common.schema.json\"}\n";
        let b = normalize("schemas/common.schema.json", schema, tag).unwrap();
        assert_eq!(b,"{\"$id\":\"https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json\"}\n");
        let a = normalize("CONFORMANCE.md", b"- **Version:** `0.0.0-example.1`\n", tag).unwrap();
        assert_eq!(a, "- **Version:** `<RELEASE_VERSION>`\n");
        assert_eq!(
            sha(a.as_bytes()),
            "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f"
        );
        assert_eq!(
            sha(b.as_bytes()),
            "667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0"
        );
        assert_eq!(
            frame([("b.json", sha(b.as_bytes())), ("a.md", sha(a.as_bytes()))]),
            "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a"
        );
    }
    #[test]
    fn runners_heading_golden() {
        let input = "# SealLink Conformance Vector Runner Contract (`v0.0.0-example.1`)\n- **Version:** `0.0.0-example.1`\n";
        let actual = normalize("vectors/RUNNERS.md", input.as_bytes(), "v0.0.0-example.1").unwrap();
        assert_eq!(
            sha(actual.as_bytes()),
            "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2"
        );
        assert!(normalize(
            "vectors/RUNNERS.md",
            input
                .replace("(`v0.0.0-example.1`)", "(v0.0.0-example.1)")
                .as_bytes(),
            "v0.0.0-example.1"
        )
        .is_err());
    }
    #[test]
    fn malformed_metadata_and_duplicate_traces_refused() {
        assert!(normalize_json(
            r#"{"version":"1","version":"1"}"#,
            "registry/test.json",
            "v1",
            "1"
        )
        .is_err());
        assert!(normalize_json(
            r#"{"nested":{"version":"1"}}"#,
            "registry/test.json",
            "v1",
            "1"
        )
        .is_err());
        let doc = r#"{"version":"1","nested":{"version":"1"},"text":"1"}"#;
        assert_eq!(
            normalize_json(doc, "registry/test.json", "v1", "1").unwrap(),
            r#"{"version":"<RELEASE_VERSION>","nested":{"version":"1"},"text":"1"}"#
        );
        let sums = format!("{LIVE}  observed-traces.json\n");
        assert!(live_trace(format!("{sums}{sums}").as_bytes()).is_err());
        assert!(live_trace(sums.to_ascii_uppercase().as_bytes()).is_err());
    }
    #[test]
    fn streamed_trace_is_hashed_before_manifest_comparison() {
        let bytes = vec![0x46; 16429];
        let digest = sha(&bytes);
        assert_eq!(
            checked_trace_hash(bytes.as_slice(), &digest).unwrap(),
            digest
        );
        assert!(checked_trace_hash(&bytes[1..], &digest).is_err());
    }
    #[test]
    fn incomplete_and_failed_runs_cannot_attest_pass() {
        assert!(outcome(TOTAL_CASES - 1, 0, ROWS, true).is_err());
        assert!(outcome(TOTAL_CASES, 1, ROWS, false).is_err());
        assert!(outcome(TOTAL_CASES, 0, "different bytes", false).is_err());
        assert_eq!(
            outcome(TOTAL_CASES, 1, "different bytes", true).unwrap(),
            "fail"
        );
        assert_eq!(outcome(TOTAL_CASES, 0, ROWS, false).unwrap(), "pass");
    }
    #[test]
    fn row_summary_validates_schema_and_canonical_bytes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let mut row = json!({"suite":"security-conformance-02-logs-contracts-spv.json","id":"example","ok":false,"verdict":"REFUSE","refusal_code":"WIRE_SIGNATURE"});
        let mut line = jcs(&row);
        line.push(b'\n');
        assert_eq!(summarize_rows(&root, &line).unwrap(), (1, 1));
        assert!(summarize_rows(&root, &[line.clone(), line].concat()).is_err());
        row["refusal_code"] = json!("");
        let mut invalid = jcs(&row);
        invalid.push(b'\n');
        assert!(summarize_rows(&root, &invalid).is_err());
    }
    #[test]
    fn official_draft27_release_pins() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        assert_eq!(compute(&root, TAG).unwrap(), required_digests());
    }
}
