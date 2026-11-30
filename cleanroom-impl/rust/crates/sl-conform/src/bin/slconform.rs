//! `slconform`: run the SealLink conformance suites and print a `pass / total` table.
//!
//! ```text
//! slconform [--suite <substr>] [--runner <name>] [--fails <n>] [--runners]
//! ```
//! Exit status 1 if any selected suite is below 100% (or a case suite did not execute every case).

use sl_conform::harness::render;
use sl_conform::{run_all, Filter, Registry};

fn usage() -> ! {
    eprintln!(
        "usage: slconform [--suite <substr>] [--runner <name>] [--fails <n>] [--runners]\n\
         \n  --suite <substr>  only suites whose name contains <substr>\
         \n  --runner <name>   only cases of runner <name> (skips direct suites and traces)\
         \n  --fails <n>       list up to <n> failing items per suite (expected vs got, detail)\
         \n  --runners         per-runner (case suites) / per-section (direct, traces) breakdown"
    );
    std::process::exit(2)
}

fn main() {
    let mut filter = Filter::default();
    let mut fails = 0usize;
    let mut groups = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--suite" => filter.suite = Some(args.next().unwrap_or_else(|| usage())),
            "--runner" => filter.runner = Some(args.next().unwrap_or_else(|| usage())),
            "--fails" => fails = args.next().and_then(|n| n.parse().ok()).unwrap_or_else(|| usage()),
            "--runners" => groups = true,
            "-h" | "--help" => usage(),
            _ => usage(),
        }
    }
    let reg = Registry::with_all();
    let reports = run_all(&reg, &filter);
    if reports.is_empty() {
        eprintln!("slconform: no suite selected");
        std::process::exit(2);
    }
    print!("{}", render(&reports, &reg, groups, fails));
    let ok = reports.iter().all(|r| r.ok());
    std::process::exit(if ok { 0 } else { 1 });
}
