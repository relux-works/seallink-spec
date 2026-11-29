//! Runs every conformance suite and prints a pass/fail table.
//! Usage: conformance [--suite <substring>] [--verbose] [--max-fail N]

use seallink::registry::{find_repo_root, Registry};
use seallink::suites::{self, Report};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut filter: Option<String> = None;
    let mut verbose = false;
    let mut max_fail = 40usize;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--suite" => {
                filter = args.get(i + 1).cloned();
                i += 1;
            }
            "--verbose" | "-v" => verbose = true,
            "--max-fail" => {
                max_fail = args.get(i + 1).and_then(|x| x.parse().ok()).unwrap_or(40);
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    let root = find_repo_root();
    let reg = match Registry::load(&root) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("registry load failed: {}", e);
            std::process::exit(2);
        }
    };
    let want = |name: &str| filter.as_ref().map(|f| name.contains(f.as_str())).unwrap_or(true);
    let mut reports: Vec<Report> = Vec::new();
    for (name, f) in suites::all() {
        if want(name) {
            reports.push(f(&reg));
        }
    }
    let mut all_ok = true;
    println!("{:<44} {:>7} {:>7} {:>7}", "suite", "total", "pass", "fail");
    for r in &reports {
        println!("{:<44} {:>7} {:>7} {:>7}", r.suite, r.total, r.passed, r.total - r.passed);
        all_ok &= r.ok();
    }
    for r in &reports {
        if !r.failures.is_empty() {
            println!("\n== failures in {} ({}) ==", r.suite, r.failures.len());
            for (id, msg) in r.failures.iter().take(if verbose { usize::MAX } else { max_fail }) {
                println!("  {} :: {}", id, msg);
            }
        }
    }
    std::process::exit(if all_ok { 0 } else { 1 });
}
