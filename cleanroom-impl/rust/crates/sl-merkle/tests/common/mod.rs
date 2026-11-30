//! Test helpers: vector loading via `sl-core` (repo-root discovery, exact JSON) and a pass tally.

use sl_core::Value;

/// Parse `vectors/<name>`.
#[allow(dead_code)]
pub fn load_vectors(name: &str) -> Value {
    sl_core::load_vector(name).unwrap_or_else(|e| panic!("load {name}: {e}"))
}

/// Hex64 field -> bytes.
#[allow(dead_code)]
pub fn h(v: &Value) -> [u8; 32] {
    sl_merkle::hash_from_hex(v.as_str().expect("hex string")).expect("hex64")
}

/// Parse a JSON literal used as a test fixture.
#[allow(dead_code)]
pub fn j(s: &str) -> Value {
    sl_core::parse_json_str(s).expect("fixture JSON")
}

/// Simple pass/total tally printed per section.
#[allow(dead_code)]
pub struct Tally {
    pub name: &'static str,
    pub pass: usize,
    pub total: usize,
    pub failures: Vec<String>,
}

#[allow(dead_code)]
impl Tally {
    pub fn new(name: &'static str) -> Self {
        Tally {
            name,
            pass: 0,
            total: 0,
            failures: vec![],
        }
    }

    pub fn check(&mut self, id: impl Into<String>, ok: bool) {
        self.total += 1;
        if ok {
            self.pass += 1;
        } else {
            self.failures.push(id.into());
        }
    }

    pub fn finish(self) {
        println!(
            "[sl-merkle vectors] {}: {}/{} pass",
            self.name, self.pass, self.total
        );
        assert!(self.total > 0, "{}: no items checked", self.name);
        assert!(
            self.failures.is_empty(),
            "{}: failed items {:?}",
            self.name,
            self.failures
        );
    }
}
