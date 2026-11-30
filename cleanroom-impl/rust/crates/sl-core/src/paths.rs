//! Repo-root discovery and exact JSON file / vector loading.

use crate::json::parse_json;
use crate::value::Value;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Environment override for the spec repo root.
pub const ROOT_ENV: &str = "SEALLINK_SPEC_ROOT";
/// Marker file whose presence identifies the repo root.
pub const ROOT_MARKER: &str = "vectors/RUNNERS.md";

/// Locate the repo root: `$SEALLINK_SPEC_ROOT` if set (must contain the
/// marker), else walk up from the current directory, then from this crate's
/// manifest directory, until `vectors/RUNNERS.md` exists.
pub fn find_repo_root() -> Result<PathBuf, String> {
    if let Ok(p) = std::env::var(ROOT_ENV) {
        let p = PathBuf::from(p);
        if p.join(ROOT_MARKER).is_file() {
            return Ok(p);
        }
        return Err(format!("{ROOT_ENV}={} does not contain {ROOT_MARKER}", p.display()));
    }
    let mut starts: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    starts.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    for s in starts {
        let mut cur: Option<&Path> = Some(&s);
        while let Some(d) = cur {
            if d.join(ROOT_MARKER).is_file() {
                return Ok(d.to_path_buf());
            }
            cur = d.parent();
        }
    }
    Err(format!("could not find {ROOT_MARKER} above the current directory (set {ROOT_ENV})"))
}

/// Cached repo root; panics with a clear message if it cannot be found.
pub fn repo_root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| find_repo_root().unwrap_or_else(|e| panic!("sl-core: {e}")))
}

/// `repo_root().join(rel)`.
pub fn repo_path(rel: &str) -> PathBuf {
    repo_root().join(rel)
}

/// Error while loading a JSON file.
#[derive(Debug, Clone)]
pub struct LoadError(pub String);

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for LoadError {}

/// Read and parse a JSON file exactly (numbers never pass through `f64`).
pub fn load_json_file(path: &Path) -> Result<Value, LoadError> {
    let bytes = std::fs::read(path).map_err(|e| LoadError(format!("{}: {e}", path.display())))?;
    parse_json(&bytes).map_err(|e| LoadError(format!("{}: {e}", path.display())))
}

/// Load `vectors/<name>` (the `.json` suffix is optional), e.g. `load_vector("wire-jcs-and-hashes")`.
pub fn load_vector(name: &str) -> Result<Value, LoadError> {
    let file = if name.ends_with(".json") { name.to_string() } else { format!("{name}.json") };
    load_json_file(&repo_root().join("vectors").join(file))
}

/// Load a JSON file by repo-relative path (e.g. `"registry/actions.json"`).
pub fn load_repo_json(rel: &str) -> Result<Value, LoadError> {
    load_json_file(&repo_root().join(rel))
}
