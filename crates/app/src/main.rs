//! harmony-chat desktop client.
//!
//! TODO: build the Discord-like feed with `eframe`/`egui` — channel list, a
//! message stream colored per user, username/color settings, channel creation.
//! For now this is a placeholder that boots the headless engine so `cargo run`
//! does something visible.

use harmony_core_types::IdentityId;
use harmony_engine::Engine;

fn main() {
    tracing_subscriber::fmt::init();

    // Placeholder identity until `harmony-identity` (passkey unlock) is wired.
    let engine = Engine::new(IdentityId([0u8; 32]));

    tracing::info!(identity = ?engine.me(), "harmony-chat booting (UI not yet wired)");
    println!("harmony-chat: scaffold is alive. Engine initialised; UI is TODO.");
}
