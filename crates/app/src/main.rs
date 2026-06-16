//! harmony-chat desktop client.
//!
//! TODO: build the Discord-like feed with `eframe`/`egui` — channel list, a
//! message stream colored per user, username/color settings, channel creation.
//! For now this is a placeholder that boots the headless engine so `cargo run`
//! does something visible.

use harmony_engine::{Engine, EngineConfig};
use harmony_identity::Keystore;
use harmony_store::MemoryStore;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    // Dev placeholder: an ephemeral identity + in-memory store so `cargo run`
    // boots the headless engine. The passkey-gated unlock flow and the durable
    // `RedbStore` are wired up in the later UI milestone (see CLAUDE.md scope).
    let path = std::env::temp_dir()
        .join(format!("harmony-dev-{}", std::process::id()))
        .join("keystore.json");
    let keystore = Keystore::create(&path, "dev", "dev-password")?;
    let identity = keystore.identity();
    let _engine = Engine::new(keystore, MemoryStore::new(), EngineConfig::default())?;

    tracing::info!(identity = ?identity, "harmony-chat booting (UI not yet wired)");
    println!("harmony-chat: scaffold is alive. Engine initialised; UI is TODO.");
    Ok(())
}
