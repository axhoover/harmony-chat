//! Tiny developer task runner. Run via `cargo xtask <task>`
//! (alias defined in `.cargo/config.toml`).

mod release;

use std::process::Command;

use anyhow::{bail, Context};

/// The pre-commit gate suite, in order — the EXACT set CI runs (see CLAUDE.md
/// "Run before every commit"). `cargo xtask ci` runs them fail-fast so one command
/// verifies a change locally before commit. Each entry is the args after `cargo`.
const CI_GATES: &[(&str, &[&str])] = &[
    ("fmt", &["fmt", "--all", "--", "--check"]),
    (
        "clippy",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
    ),
    // `--test-threads=1`: the runner/transport integration tests each spin up real iroh
    // endpoints on a per-test CURRENT-THREAD tokio runtime; running them num-CPUs-parallel
    // oversubscribes the machine and causes occasional 20s-timeout flakes — and a
    // dependency's Drop then panics during the unwind, aborting the whole test binary
    // (SIGABRT). Run them one at a time (the proven-reliable isolation pace). The pure unit
    // tests are sub-millisecond, so the only real cost is the integration suite going serial.
    (
        "test",
        &["test", "--workspace", "--locked", "--", "--test-threads=1"],
    ),
    (
        "deny",
        &["deny", "check", "advisories", "bans", "sources", "licenses"],
    ),
];

fn main() -> anyhow::Result<()> {
    let task = std::env::args().nth(1).unwrap_or_default();
    let argument = std::env::args().nth(2);
    let second = std::env::args().nth(3);
    match task.as_str() {
        "ci" => run_ci(),
        "release-manifest" => release::manifest(argument.as_deref(), second.as_deref()),
        "release-next" => release::next(argument.as_deref(), second.as_deref()),
        "release-verify" => release::verify(argument.as_deref()),
        "release-version" => {
            println!("{}", release::workspace_version()?);
            Ok(())
        }
        other => {
            eprintln!(
                "unknown task: {other:?}. available: ci, release-next, release-manifest, \
                 release-verify, release-version"
            );
            std::process::exit(2);
        }
    }
}

/// Run every CI gate in order, fail-fast. Each gate inherits stdio so its output
/// streams live; the first non-zero exit aborts and names the failing gate.
fn run_ci() -> anyhow::Result<()> {
    // `CARGO` is set by cargo when it invokes this binary; fall back to `cargo` on
    // PATH if it is somehow absent (no unwrap/panic per the house rules).
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    for (name, args) in CI_GATES {
        println!("\n=== cargo {} ===", args.join(" "));
        let status = Command::new(&cargo)
            .args(*args)
            .status()
            .with_context(|| format!("failed to spawn the `{name}` gate"))?;
        if !status.success() {
            bail!("CI gate `{name}` failed ({status}); fix it and re-run `cargo xtask ci`");
        }
    }
    println!("\nAll CI gates passed \u{2714}");
    Ok(())
}
