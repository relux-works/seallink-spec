//! Shared helpers for sl-ledger vector tests (private copy of repo-root discovery).
#![allow(dead_code)]

use serde_json::Value;
use std::path::{Path, PathBuf};

/// Repo root: `SEALLINK_SPEC_ROOT`, else walk up from the crate dir / cwd to `vectors/RUNNERS.md`.
pub fn repo_root() -> PathBuf {
    if let Ok(p) = std::env::var("SEALLINK_SPEC_ROOT") {
        return PathBuf::from(p);
    }
    let starts = [PathBuf::from(env!("CARGO_MANIFEST_DIR")), std::env::current_dir().unwrap()];
    for s in starts {
        let mut d: &Path = &s;
        loop {
            if d.join("vectors/RUNNERS.md").exists() {
                return d.to_path_buf();
            }
            match d.parent() {
                Some(p) => d = p,
                None => break,
            }
        }
    }
    panic!("repo root with vectors/RUNNERS.md not found (set SEALLINK_SPEC_ROOT)");
}

pub fn load_json(rel: &str) -> Value {
    let p = repo_root().join(rel);
    let s = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
    serde_json::from_str(&s).unwrap()
}

pub fn hex(v: &Value) -> Vec<u8> {
    sl_ledger::hashes::from_hex(v.as_str().expect("hex string")).expect("lowercase hex")
}

pub fn arr(v: &Value) -> &Vec<Value> {
    v.as_array().expect("array")
}

pub fn s(v: &Value) -> &str {
    v.as_str().expect("string")
}

pub fn parse_action(v: &Value) -> u8 {
    u8::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap()
}

/// Per-section pass counter printed at the end of a test (`cargo test -- --nocapture`).
pub struct Tally {
    pub section: &'static str,
    pub passed: usize,
}

impl Tally {
    pub fn new(section: &'static str) -> Self {
        Tally { section, passed: 0 }
    }
    pub fn ok(&mut self) {
        self.passed += 1;
    }
}

impl Drop for Tally {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            println!("[sl-ledger vectors] {}: {} passed", self.section, self.passed);
        }
    }
}
