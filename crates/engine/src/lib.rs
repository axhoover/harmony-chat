//! The headless client core: a synchronous, **sans-io** decision/state machine
//! that wires identity + crypto + relay + store + ordering into one client.
//!
//! # Sans-io / effect-returning
//! The core never performs I/O of its own. Every method MUTATES engine state and
//! RETURNS an [`EngineStep`] of effects:
//! - [`EngineStep::events`] — things to surface to the UI ([`EngineEvent`]).
//! - [`EngineStep::effects`] — side effects in the order they were produced, each
//!   naming its carrier ([`Effect`]): a relay-framed [`Outbound`] broadcast, an
//!   addressed [`KeyExchange`] artifact (KeyPackages and Welcomes do NOT ride a
//!   space broadcast), a profile or file blob operation, or a media datagram.
//!
//! The async driver (`harmony-runner`) carries out each effect via
//! `harmony-transport` and hands `events` to the UI. Because the core is
//! pure of async/network/clock — **time enters only as a caller-supplied
//! `now_ms`**, exactly like `harmony-relay` — two engines can be tested by a
//! harness that shuttles each [`Outbound`] into the other's [`Engine::handle_inbound`].
//! See the integration tests.
//!
//! NON-TEST code here depends on NEITHER iroh NOR `harmony-transport`, and names
//! no OpenMLS type directly (`harmony-crypto` re-exports the one signer type the
//! engine must hold and owns the signer constructor). See CLAUDE.md.
//!
//! # Identity binding (identity v2)
//! Each DEVICE is its own MLS leaf. The leaf's signature key is the keystore's
//! device key, and its credential is the device's self-contained
//! `DeviceCredential` (the account log plus a root-signed cert for that key), so
//! MLS authenticates a frame to an ACCOUNT ([`IdentityId`]) and a device. The
//! engine derives its MLS signer once at construction via
//! [`harmony_crypto::signer_from_device`] over the keystore's exported device seed
//! (the ONLY place that secret leaves the keystore).
//!
//! The engine keeps a cache of other accounts (learned from roster credentials and
//! `AppPayload::Account` records, persisted through `AccountStore`) and drops any
//! frame from a device its account has revoked; one designated member then removes
//! the revoked leaves. See `docs/identity.md`.
//!
//! # Finalization (the settle window)
//! A locally-issued membership/self-update commit is staged PENDING, not merged.
//! [`Engine::tick`] finalizes a pending commit that has gone uncontested for
//! `settle_window_ms`. If a competitor arrives first, [`Engine::handle_inbound`]
//! resolves the epoch immediately (coordinator-free tie-break). This settle-window
//! rule is a deliberate simplification that is correct under the project's
//! single-concurrent-commit + no-suppression scope (see CLAUDE.md); deciding the
//! window from real network timing is async-runner policy, the next milestone.
//!
//! # Passive settle window (HIGH-1)
//! A peer with NO pending commit of its own that receives a LIVE foreign commit for
//! its CURRENT epoch does NOT apply it immediately — it BUFFERS same-epoch competitors
//! for `passive_settle_window_ms` (short, ~3 s), then applies only the BLAKE3 min-hash
//! AUTHENTIC winner (the same value each committer computes). This closes a same-epoch
//! divergence: under delivery reordering a relay could otherwise deliver the LOSER
//! first, stranding the passive peer on a different `E+1` branch with the SAME epoch
//! number (so catch-up never detects it). A catch-up BATCH carries already-resolved
//! winners in order and is applied immediately, never buffered.

mod config;
mod engine;
mod types;

pub use config::{
    EngineConfig, CATCH_UP_DIRECT_BUDGET, CATCH_UP_GOSSIP_BUDGET, MAX_COMMIT_FRAME_BYTES,
    MAX_WELCOME_BYTES,
};
pub use engine::{
    apply_context_edit, authorize_commit, authorize_context_change, authorize_owner,
    context_fully_read, decode_roles, decode_space_context, depot_frame_is_commit, encode_roles,
    encode_space_context, logical_cap, AdmissionCheck, ContextRefusal, DepotApplied, DepotFrame,
    DirectPolicy, DirectStatus, DirectSummary, Engine, EngineStore, DEPOT_COMMIT_WINDOW_MS,
    JOIN_ASK_RESEND_MS, LOGICAL_PER_EPOCH, MAX_DIRECT_OUTBOX, MAX_DIRECT_ROUTES, MAX_REQUEST_ITEMS,
    MAX_REQUEST_ITEM_BYTES, NEWCOMER_HISTORY_OPS, PROTOCOL_VERSION, REQUEST_EXPIRY_MS,
    REQUEST_RESEND_MS, ROLES_VERSION, SIBLING_NOTICE_INTERVAL_MS,
};
/// The relay frame tags, so a host can tell a live MLS frame from a catch-up
/// control frame without depending on `harmony-relay`.
pub use harmony_relay::{TAG_DIRECT, TAG_LIVE, TAG_RELAY, TAG_SIGNAL};
pub use types::*;

/// The SFrame cipher suite selector for media calls, re-exported so a host can name
/// it when overriding [`EngineConfig::call_cipher_suite`].
pub use harmony_media_sframe::CipherSuite as CallCipherSuite;

/// The identity of one run of this peer's store-and-forward buffer, re-exported so
/// a host can mint one for [`Engine::new`] (fresh from the OS CSPRNG per
/// construction; see its docs).
pub use harmony_relay::RelayInstance;

/// Media-plane public types re-exported for the runner (the carrier shell): a media
/// track id, its wire kind, an outbound media datagram + its recipients, and the
/// SFrame [`Kid`] (the RFC 9605 §5.2 sender key id, surfaced by [`Engine::media_send_ctr`]
/// for durable send-counter persistence). These carry ONLY opaque bytes + ids /
/// scalars — no `media-core` internal type leaks.
pub use harmony_media_core::{Kid, OutboundMedia, TrackId, TrackKind};

/// A [`RelayInstance`] unique within this test process, standing in for the
/// host's fresh-from-the-CSPRNG instance per [`Engine::new`].
#[cfg(test)]
pub(crate) fn test_relay_instance() -> RelayInstance {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    RelayInstance(bytes)
}

#[cfg(test)]
mod bundle_tests;
#[cfg(test)]
mod call_keys_tests;
#[cfg(test)]
mod media_lane_tests;
#[cfg(test)]
mod newcomer_tests;
#[cfg(test)]
mod revive_tests;
