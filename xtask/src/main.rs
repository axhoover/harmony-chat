//! Tiny developer task runner. Run via `cargo xtask <task>`
//! (alias defined in `.cargo/config.toml`).

fn main() -> anyhow::Result<()> {
    let task = std::env::args().nth(1).unwrap_or_default();
    match task.as_str() {
        "ci" => println!("TODO: cargo fmt --check && cargo clippy -- -D warnings && cargo test"),
        other => println!("unknown task: {other:?}. available: ci"),
    }
    Ok(())
}
