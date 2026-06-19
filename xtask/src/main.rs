//! Tiny developer task runner. Run via `cargo xtask <task>`
//! (alias defined in `.cargo/config.toml`).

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
            "--",
            "-D",
            "warnings",
        ],
    ),
    ("test", &["test", "--workspace"]),
    (
        "deny",
        &["deny", "check", "advisories", "bans", "sources", "licenses"],
    ),
];

fn main() -> anyhow::Result<()> {
    let task = std::env::args().nth(1).unwrap_or_default();
    match task.as_str() {
        "ci" => run_ci(),
        other => {
            eprintln!("unknown task: {other:?}. available: ci");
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
