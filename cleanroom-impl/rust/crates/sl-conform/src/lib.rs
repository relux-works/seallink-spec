//! # sl-conform — SealLink v1.0.0-draft.16 conformance harness (`vectors/RUNNERS.md`)
//!
//! * [`case`]: [`Case`] model + loader for the runner-dispatched suites (validated against
//!   `schemas/runner-contract.schema.json`), expected-outcome rule, typed input accessors.
//! * [`outcome`]: [`Verdict`], [`Outcome`], [`Expected`] and the exact-match pass rule.
//! * [`config`]: [`VerifierConfig`] — RUNNERS.md §2 defaults and §2.1 module selection.
//! * [`registry`]: runner name → `fn(&Case) -> Outcome`; [`runners`] holds one module per area,
//!   each with `pub fn register(reg: &mut Registry)`.
//! * [`direct`] / [`traces`]: Phase A direct suites and sequential traces (`fn(&Value) -> DirectResult`).
//! * [`harness`]: execution with panic isolation, the 100% gate ([`SuiteReport::ok`]) and the table.
//!
//! ## Adding a runner
//! ```ignore
//! // crates/sl-conform/src/runners/exec.rs
//! use crate::{Case, Outcome, Registry};
//! pub fn register(reg: &mut Registry) {
//!     reg.register("invocation", run_invocation);
//! }
//! fn run_invocation(case: &Case) -> Outcome {
//!     let cfg = case.config();            // §2 defaults + §2.1 modules
//!     let inv = match case.require("invocation") { Ok(v) => v, Err(e) => return Outcome::harness_error(e) };
//!     /* ... */ Outcome::refuse("GRANT_CLOSED")
//! }
//! ```

pub mod case;
pub mod config;
pub mod direct;
pub mod harness;
pub mod outcome;
pub mod registry;
pub mod runners;
pub mod traces;

pub use case::{expected_of, load_cases, Case, CaseLoadError, CaseSuite};
pub use config::{select_modules, VerifierConfig, MAINNET_GENESIS, MODULE_TAGS};
pub use direct::{Check, DirectKind, DirectResult, DirectSuite, DIRECT_SUITES};
pub use harness::{catch, run_all, run_case, run_case_suite, run_direct_suite, run_suite, suite_names, CaseResult, CaseStatus, Filter, SuiteReport};
pub use outcome::{Expected, Outcome, Verdict};
pub use registry::{Registry, RunnerFn, KNOWN_RUNNERS};
