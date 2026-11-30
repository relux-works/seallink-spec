//! Shared helpers for sl-ledger vector tests (private copy of repo-root discovery).
#![allow(dead_code)]

pub use sl_core::Value;

/// Load a repo-relative JSON file through sl-core (repo-root discovery honours `SEALLINK_SPEC_ROOT`).
pub fn load_json(rel: &str) -> Value {
    sl_core::load_repo_json(rel).unwrap_or_else(|e| panic!("load {rel}: {e}"))
}

/// serde_json literal -> sl-core exact value.
pub fn sv(v: serde_json::Value) -> Value {
    sl_core::parse_json(&serde_json::to_vec(&v).unwrap()).unwrap()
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
            println!(
                "[sl-ledger vectors] {}: {} passed",
                self.section, self.passed
            );
        }
    }
}
