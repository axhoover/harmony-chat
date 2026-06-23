SECURITY AUDIT (READ-ONLY) — engine (AppPayload envelope, §7.2 media binding, MessageId, author binding)

== Your role ==
Independent security reviewer of EXISTING shipped code. READ-ONLY: no file changes, no git. You MAY
read code, run `cargo test`/build, web-search. Deliverable = a severity-ranked findings report as your
final message. Adversarial mindset; cite file:line; one concrete fix per finding. Fresh cold audit.

== System context ==
harmony-chat: P2P, E2E-encrypted, serverless MLS (OpenMLS) group chat over iroh. `crates/engine` is
the headless sans-io client core. The post-decrypt app-frame plaintext is a versioned, kind-tagged,
length-delimited envelope (Compat-M1/M2/M3): `[APP_PAYLOAD_V2] ‖ postcard(AppEnvelope{ kind:u32,
body:Vec<u8> })`, append-only kind registry (CHAT/PROFILE/PRESENCE/CHAT_EXT/VERSION/STATUS); unknown
kind → skip (Ok(None)); also reads legacy V1. A future `Content` variant rides framed `KIND_CHAT_EXT`
(`WireMessage{header, content_kind, content_body}`) → unknown content_kind → `Content::Unknown` (a
visible placeholder, decode-only). `MessageId` = blake3 over `postcard(Content)`, rides the wire header
and is NEVER recomputed on receive. The media plane enforces §7.2 sender↔KID in `unprotect`.

== Scope ==
`crates/engine/` — read `src/engine.rs` (large) + the rest. FOCUS:
- The envelope codec: `encode_payload`/`decode_payload`, `AppEnvelope`, the kind registry,
  `encode_chat_body`/`decode_framed_content`, `Content::Unknown` (UnsendableContent), the V1-read path.
- §7.2 media: where `unprotect`/inbound media checks `header_kid == roster_kid(authenticated_sender)`
  and drops on mismatch; the witnessed-epoch / `is_behind` / `SyncStateChanged` logic; the
  superseded-epoch staleness guard.
- `MessageId` content-addressing: it rides the header and is not recomputed — what stops a peer from
  lying about `id` (id≠hash(content)) to spoof content-addressing, dedupe, or reply-targets?
- The **author == MLS-sender** binding (the app-level check). NOTE: a separate audit found that
  `crypto` never verifies `credential == leaf signature_key` (in-group impersonation) — assess how
  much the engine's author binding depends on that unproven equality, but the fix is in crypto.

== Threat model ==
Active network attacker + a MALICIOUS PEER (admitted member running a modified client) crafting
arbitrary app frames / envelopes / headers. Out of scope: a withholding relay (liveness); the crypto
leaf-binding gap itself (separate audit) — but DO note engine consequences.

== Audit checklist (at least) ==
1. **Envelope parsing on untrusted bytes:** version-byte boundary, postcard decode bounds, the
   unknown-kind skip (does it advance the ratchet correctly / can a crafted kind desync or panic?),
   the framed `WireMessage` walk-past-unknown-content_kind (the postcard Vec<u8> prefix), truncated
   trailing fields. Any panic (indexing/unwrap/expect) on attacker bytes?
2. **MessageId integrity:** since `id` rides the header and isn't recomputed — can a peer set
   `id ≠ blake3(postcard(content))` to: collide/overwrite another message, poison dedupe, hijack a
   reply/reaction target, or break content-addressing assumptions elsewhere? Should the receiver
   recompute + reject mismatches?
3. **§7.2 enforcement:** is `header_kid == roster_kid(sender)` checked BEFORE any key use, on EVERY
   inbound media frame, with the sender taken from the authenticated transport handshake (not a wire
   hint)? Any bypass (pre-attestation, epoch edge, unknown sender)?
4. **author==sender:** is `message.author == authenticated_mls_sender` enforced for chat frames? Can a
   member post as another author (given a correct MLS sender)? Interaction with the crypto leaf gap.
5. **Version skew / downgrade:** the V1-read courtesy + the unknown-kind skip + PROTOCOL_VERSION beat —
   can an attacker force a downgrade to a weaker path, or forge a higher version to stall a peer
   (is_behind)? Is the version beat authenticated (rides the MLS app rail)?
6. **Disappearing messages / lifetime:** can a crafted lifetime_ms cause issues (overflow, never-expire,
   instant-expire of others')?
7. **Replay / ordering at the engine layer** (distinct from store): can a replayed app frame double-apply
   (reactions, etc.)?
8. **Panic-safety / error oracles** throughout the decrypt→decode→apply path.

== Deliverable (final message) ==
Overall VERDICT (is the wire-envelope + §7.2 + MessageId + author binding sound under the threat
model?). Findings ranked Critical/High/Medium/Low/Nit — title · file:line · attack sketch · fix. GOOD
properties to preserve. Anything you could NOT verify. Skimmable. Do not modify files.
