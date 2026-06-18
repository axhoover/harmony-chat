# Revisit-before-real-use list
These are the deferred items, roughly in order of how much they'd bite. None block a prototype; all matter before anyone relies on it.

## Security / correctness

1. Unaudited crypto, top to bottom. OpenMLS itself is reference-quality, but your envelope encryption, the identity↔MLS binding, the conflict resolver, the relay framing, the media-plane SFrame/key-bridge, and the endpoint↔identity attestation (`harmony-attestation` — a standard challenge-response / channel-binding construction, but bespoke) are all bespoke and unreviewed. Nothing here has had an adversarial eye. This is the headline caveat.
2. Plaintext MLS handshakes leak membership metadata. You chose PURE_PLAINTEXT_WIRE_FORMAT_POLICY so commit epochs are visible (it's what makes conflict detection clean). The cost: any relaying peer sees who joined/left which channel and when, even though it can't read messages. The TODO to encrypt handshakes once ordering carries epoch metadata is the fix.
3. The lurker catch-up gap. A peer that joins, never sends, and goes offline can't catch up beyond the 3-day TTL — implicit-ack GC prunes a sole originator's buffer immediately. Decide whether "lurkers miss history" is acceptable product behavior; if not, this needs explicit acks or a different GC rule.
4. Suppression and malicious reordering are explicitly out of the threat model. A buffering peer that silently withholds frames costs only liveness today, but there's no detection. Fine for trusted-ish groups, not for adversarial ones.
5. The "exactly one inviter" routing assumption. KeyExchange routing leans on single-concurrent-commit-per-channel. It's consistent with the rest of the design, but it's load-bearing and undocumented as a system-wide invariant — worth writing down before someone builds a feature that violates it.

## Robustness / scale

6. Multi-commit partition healing is unsolved (the documented boundary). Two subgroups that each build several commits during a real network partition won't reconcile — only single concurrent commits converge. A long partition is the trigger.

7. Gossip's ~4 KiB frame cap, no chunking. Large messages and any file/image feature need iroh-blobs or framing you haven't built.

8. No key-package directory. Joining requires the inviter to be online at invite time; there's no offline "leave a key package for later" store.

9. Runner is network-tested only. Its correctness rests on 4 loopback integration tests, not a deterministic suite (correct for an I/O shell, but thinner coverage than the core).
Operational

10. Keystore unlock is password-only in practice — the platform-passkey path (PlatformPrfEvaluator) is still stubbed. Fine for a prototype, but "passkey login" isn't real yet.

11. No key rotation / device management / account recovery story. Lose the keystore, lose the identity.

## GUI (`harmony-app`)

12. Profile propagation is built, with one caveat. A signed, self-verifying `ProfileRecord` (name/colour/status, last-writer-wins, detached Ed25519 over a canonical encoding) rides a generalized `AppPayload` app frame (`Chat | Profile`, versioned); the engine verifies (author == MLS sender + signature), caches it durably (`ProfileStore`), and announces on local edit / join / new-member (deduped). The GUI renders propagated names/colours, falling back to the deterministic identity-derived look when unknown. CAVEAT: profile announces are buffered for catch-up only BEST-EFFORT (same store-and-forward retention as chat), so a brand-new, not-yet-meshed joiner relearns a profile via the on-new-member live re-announce or the author's next edit — not reliably via history pull (the same "lurker gap" as item 3). The durable cross-restart guarantee is the persisted cache, not the buffer. Encrypted handshakes (item 2) would let the rail carry membership-private records too.
13. ~~Theme `System` does not auto-detect the OS appearance — it falls back to dark.~~ DONE. `System` (now the DEFAULT) maps to a distinct `data-theme="system"` whose CSS variables are driven by the webview's own `prefers-color-scheme` media query, so it follows the OS light/dark appearance live — no Rust OS-detection crate, no restart. When the platform cannot report an appearance it still falls back to the dark palette; Light/Dark remain explicit pins. (Relies on the platform webview honouring `prefers-color-scheme` from the OS; verified on macOS WKWebView.)
14. Manual peer bootstrap only (no discovery directory). First contact between two users is still a copy-pasted `PeerAddr` connection string (base64+postcard) OR a `harmony://join/…` invite link (item 29), which is the same `PeerAddr` + the channel name, pasted into the Join box. The transport endpoint key is now PERSISTED (`endpoint_key` in the data dir, separate from the identity keystore), so the `EndpointId` is stable across restarts: a connection string survives a restart, and in `internet` mode dial-by-`EndpointId` discovery re-resolves a peer whose IP/port changed. The runner keeps a DURABLE per-channel address book of every member it learns (from join bootstrap + every inbound direct envelope's reply-to), persisted opaquely via `harmony-store` (`ChannelPeerStore`), and on launch re-subscribes every joined channel and re-dials those peers — so a restart reconnects automatically without re-pasting, and even a FOUNDER (which has no inviter) re-forms the mesh. Still deferred: a discovery directory / key-package store for offline first contact, and `local`-mode reconnect (no discovery there, so a restarted peer's new ephemeral port is unreachable by an old connection string — `internet` mode is the supported path).
15. Scope-out UI: the remaining unbuilt UI is an emoji-shortcode PICKER (insertion UI; RENDERING is done — item 18) and voice/video calls. DONE since this was written: profile-picture upload (milestone 1B), the right-hand member list + per-member presence (feature 3), and file/image/video attachments (feature 4 — image/video render inline, other types as a download card; see items 36–38).
16. GUI is not integration-tested. Only the pure bits are unit-tested (settings round-trip, deterministic colour-from-identity, connection-string codec); the rendering/wiring is validated by building + launching, not by an automated UI harness (consistent with item 9's philosophy).
17. ~~Presence is SELF-ONLY.~~ DONE (feature 3b). Per-member presence now ships: a right-hand members sidebar (roster × cached profiles) with an online/offline/unknown dot per member, driven by an ephemeral `AppPayload::Presence(PresenceBeat{online, sent_ms})` heartbeat on the **MLS app rail** (so it is authenticated to its MLS sender — no identity↔transport mapping needed — and confidential to the channel). Beats are EVENT-DRIVEN for snappiness: the runner beats on each overlay (re)connect (`Internal::ConnectivityUp` off the connection watch), replies when it learns a peer just came online (the reply handshake, debounced), and treats a sent message as a beat; a FRESH inbound chat message (within `RECENT_MESSAGE_MS` = 5min) marks its sender online in the engine (so a chatty member needs no explicit beat). A periodic sweep only beats a channel it has been quiet on for `RunnerConfig.presence_interval` (5min). A best-effort goodbye fires on shutdown. The engine keeps an in-memory per-member last-seen map (reorder-guarded by `sent_ms`), flips a member offline on a goodbye OR via the `tick` staleness sweep (`PRESENCE_STALE_MS` = 11min, > the 5min beat cadence so a quiet member does not flap), and emits `EngineEvent::PresenceChanged`. Beats are NEVER logged and NEVER `relay.observe`'d (ephemeral; no catch-up replay). Self-only overlay connectivity (`ConnectionChanged`) is unchanged. KNOWN TRADEOFF (the MLS-rail cost): every beat advances the sender's MLS application ratchet (so each beat is one `persist_group` snapshot — N writes/min/channel per peer; fine for small groups, a scale concern for large ones) AND consumes one application generation. A peer offline long enough to miss very many of a chatty sender's beats can exceed OpenMLS's default forward-ratchet window (`maximum_forward_distance` = 1000 ≈ 16h of 60s beats) when later catching up that sender's chat — a long-offline-peer bound, degrading gracefully to a skipped/undecryptable frame, not a crash. An UNSIGNED out-of-band presence rail (a signed gossip frame like `ProfileRecord`, no MLS ratchet consumption) sidesteps both costs at the price of leaking who-is-online to relaying peers (metadata only); revisit if presence faces large groups or adversarial scale. Still NOT a delivery/read receipt and still best-effort.

## Markdown rendering (`harmony-app`, display-only — item 18)

18. Markdown + emoji-shortcode rendering ships as a pure, view-time transform (`crates/app/src/render/markdown.rs`, unit-tested; mapped to typed rsx in `render/mod.rs`). Wire format is untouched — still plain `Content::Text`. Deliberately deferred from this milestone:
    - **Inline images via iroh-blobs.** Images currently render as their alt text only, with NO fetch and no image node. Real inline image transfer (and avatars) belongs to the separate avatars / iroh-blobs milestone (and inherits item 7's ~4 KiB frame-cap / chunking problem).
    - **Tables, tasklists, footnotes.** The corresponding pulldown-cmark `Options` are left disabled; such input degrades to readable text without panicking. Enable + render when there's a layout need.
    - **Render-tree memoization per message.** `render()` re-parses on each `Markdown` re-render (which, given Dioxus component memoization, only happens when the message text prop changes). If profiling later shows re-parse cost on large feeds, cache the `Vec<Block>` per `MessageId`.
    - DONE since the initial milestone: bare-`http(s)://`-URL autolinking (our own scanner, since pulldown-cmark has no bare-URL option) and shortened link display (`host/…`, full url on hover/click). Custom `[label](url)` labels are kept verbatim. Remaining nuance: only `http`/`https` bare urls autolink (not `www.`-only or other schemes), and trailing-punctuation trimming is heuristic.

## User profiles + avatars (milestone 1A — signed profiles + iroh-blobs)
Milestone 1A landed the signed `ProfileRecord` avatar field, the content-addressed blob primitive (`transport::serve_blob`/`fetch_blob` over iroh-blobs `=0.103.0`), an out-of-channel profile-record pull ALPN, and the engine/runner wiring + image normalization. HEADLESS — no GUI for avatars yet. Deliberately deferred:

19. **Presence (online/away).** Per-member presence is unbuilt and should be UNSIGNED / EPHEMERAL (a heartbeat or transport-liveness signal), not a signed record — it changes too often to sign and means nothing once stale. Needs the identity↔transport mapping discussion (item 17). Do NOT shoehorn it into `ProfileRecord`.

20. **Gossip push-on-change of records (v1 is pull-on-click).** A profile/avatar `ProfileRecord` is currently learned either via the in-channel MLS announce rail (best-effort) or an EXPLICIT direct pull (`refresh_profile` → profile ALPN). There is no out-of-channel push: a peer does not proactively learn that someone's profile changed until it next pulls. A lightweight "profile changed, version N" gossip nudge (record only, never bytes) would close this; bytes would still be pulled on demand.

21. **Confidential / encrypted avatars for private channels.** v1 avatars are integrity-only and public-by-reach: the blob is served to anyone who knows the hash and can dial the provider, and the profile ALPN answers any caller. Fine for public channels; a private channel wants the avatar bytes (and maybe the record) encrypted to the membership. This rides the same "encrypt handshakes / membership-private records" work as item 2/12.

22. **Re-signing profiles on key rotation.** A `ProfileRecord` is signed by — and its `identity` IS — the long-term Ed25519 key. There is no key rotation story (item 11), so there is no story for re-signing existing profiles (or migrating their `version` / avatar pins) under a new key. Decide alongside rotation.

23. **Abuse / rate-limiting beyond the field caps.** The only abuse defenses today are the per-field caps (name/status scalar+byte limits), `MAX_AVATAR_BYTES`, the pre-decode source-size guard, and bao length/hash verification on fetch. There is no rate-limiting of profile pulls or blob fetches, no quota on how many distinct avatars a peer may make us cache, and no backpressure on a peer that spams `set_profile`. A withholding/oversharing peer costs only local resources today; revisit if this faces adversarial load.

24. **General large-file transfer reusing this blob primitive.** `serve_blob`/`fetch_blob` are deliberately content-type-agnostic and are the foundation for the later file-transfer milestone (item 7's chunking is already handled by iroh-blobs' bao streaming). Still missing for general files: a durable (on-disk `FsStore`) backing instead of the current in-memory `MemStore`, a real GC sweep honoring the tag scheme + TTL, progress reporting, and a `Content::FileRef` wire type so files ride chat messages.

## Profile UI (milestone 1B — Dioxus own-profile editor + click-to-view)
Milestone 1B surfaced 1A in the GUI: a display-only `ProfileView`/`AvatarImage`
view-model in `harmony-runner`, an own-profile editor (name/status/colour + avatar
picker via `rfd`), click-to-view peer profile cards (pull-on-click via
`open_peer_profile`), base64 `data:` URI avatar rendering, and an own-avatar
re-serve shim. Deliberately deferred:

25. **Profile signing domain separation (do BEFORE the next record-version bump).** `ProfileRecord::signing_bytes` is a hand-rolled `b"harmony-profile-record:v1" || …` prefix, and the SAME long-term Ed25519 key also signs MLS `SignContent` (RFC 9420 §5.1.2). On the next record-version bump, migrate to EXPLICIT domain separation; in the interim, VERIFY the profile signing input cannot collide with any MLS-signed message (different label/struct framing means a profile-record byte string can never be parsed as a valid `SignContent`, and vice versa). No collision is currently known, but it is unproven and unlabelled — write the proof or the migration before extending the record.
26. **Presence / online indicator in the profile card.** The card shows the cached profile and a transient "couldn't refresh" state, but no per-member online/away indicator. This is the same identity↔transport-mapping + unsigned-ephemeral-presence work as items 17 and 19; do not shoehorn it into the card before that design exists.
27. **Replace the own-avatar re-serve shim with `FsStore` (item 24).** The blob store is in-memory, so the runner persists OUR normalized avatar bytes to `<data_dir>/avatars/<hex-hash>` and re-serves them on startup (`RunnerConfig.avatar_dir` / `restore_own_profile`). This is a stopgap: a real on-disk `FsStore` backing for iroh-blobs makes both own and FETCHED blobs durable across restarts and retires the shim (and the separate re-publish-own-record-on-startup step).
28. **Avatar cropping / zoom UI in the picker.** The picker takes a file and the runner centre-crops + downscales to 256² (1A `resize_to_fill`). There is no interactive crop/zoom/reposition before upload — the user cannot choose the crop region. Add a cropping affordance when avatar polish matters.

## Quality-of-life UI (custom CSS, invites, theme)
A display-only batch in `harmony-app`: user custom CSS, channel invite links, and
the theme auto-detect (item 13, now DONE). Deliberately deferred:

29. **OS-level invite deep-linking (`harmony://` click-to-launch).** Invites ship as `harmony://join/<base64>` links (`crates/app/src/invite.rs`: channel name + the creator's `PeerAddr`, the single bootstrap/inviter — respecting the "exactly one inviter" routing of item 5 and the "inviter online at join time" constraint of item 8). v1 is PASTE-TO-JOIN: the recipient pastes the link into the Join box, which decodes it (preferred over a raw connection string, disambiguated by the scheme) and joins in one step — fully cross-platform, NO OS registration. Deferred: registering the `harmony://` scheme system-wide so CLICKING a link in a browser/chat launches the app and joins automatically. That needs per-OS packaging the project does not have yet (the app runs via `cargo run`/`dx serve`, no bundle): macOS `CFBundleURLTypes` in an `.app` Info.plist + `application:openURLs:`, Linux a `.desktop` `x-scheme-handler/harmony` MIME entry, Windows `HKCR\harmony` registry keys — plus single-instance coordination to forward the URL to an already-running instance. The URI format is chosen so this is a drop-in later. Also still missing (shared with item 8): redeeming an invite while the inviter is OFFLINE (no key-package directory).

30. **Custom CSS is unsandboxed and unversioned.** A user can import a stylesheet (`<data_dir>/custom.css`, layered over the bundled theme via a `<style id="harmony-user-css">` synced with `document::eval`; toggle + Clear + download-default/-current in Settings). It is display-only and cannot inject markup/script (assigned via `textContent`, never parsed as HTML), but it CAN break the layout, and it targets the current class names with no stability guarantee — a future UI refactor may silently break a user's CSS. There is no "safe subset", no theme-API, and no migration. Acceptable for a power-user escape hatch; revisit (a documented theming contract / class allowlist) if it becomes load-bearing.

## Message auto-deletion (feature 1 — disappearing messages)
Per-message auto-deletion shipped: `Message.lifetime_ms: Option<u64>` (`None` = forever) is author-stamped, sent with each message, and every peer (and the author) deletes it once the window elapses since `wall_clock_ms`. The engine drops already-expired inbound frames (covers live + catch-up replay), sweeps the durable log on a throttled `tick` (`EXPIRY_SWEEP_INTERVAL_MS` = 30s) emitting `MessageDeleted`, and the runner filters expired messages from `history` for display. The store migrates pre-feature rows transparently (`decode_message` tries the current postcard layout, falls back to a `LegacyMessage` shape → `lifetime_ms: None`). UI: a per-user "Auto-delete my messages" preset (Settings, default **1 year**, plus Forever / 1h / 1d / 1w / 30d). `lifetime_ms` is deliberately NOT part of the content-addressed `MessageId` (a message's identity is independent of its lifetime; only its author can send it). Deliberately deferred:

32. **Channel-wide auto-delete (the bonus).** A channel creator setting one lifetime for the WHOLE channel (each message then lives min(its own, the channel's)) is NOT built. It needs a propagated, founder-authored channel-policy record — most naturally a new signed record on the `AppPayload` rail (like `ProfileRecord`, last-writer-wins) — plus a notion of "the channel creator", which MLS does not track (no owner/admin role; anyone could claim it without an enforced founder identity). Per-message is the v1; design the policy record + founder attribution together before building.

33. **Auto-delete wire/stored compatibility + granularity.** The STORED form is migrated (legacy decode above), so existing on-disk history survives the upgrade. The WIRE form is not cross-version: a peer on the pre-`lifetime_ms` build cannot decode a new `AppPayload::Chat` frame (postcard hits EOF) — it surfaces as a skipped frame (non-fatal, logged), consistent with the same-version-upgrade assumption (all peers upgrade together; relay buffers are memory-only and clear on restart). Also: the display path filters expired messages instantly, but durable deletion is bounded by the 30s sweep throttle, and the sweep is an O(log size) full scan — fine at prototype scale, but a sub-minute lifetime or a very large log would want a finer sweep / an expiry index. The shortest UI preset is 1 hour, so this is not currently exercised.

## Message delivery during membership churn (feature 2)

34. **Sends during a member add no longer get silently eaten — partially.** A message sent WHILE the sender's OWN add/remove/self-update commit is pending is held back (local-echoed + logged, shown "sending") and flushed — re-encrypted at the NEW epoch — once that commit finalizes/resolves (`Engine` `pending_sends` + `flush_pending_sends`, called on every epoch-advancing path: finalize, conflict win/loss, foreign-applied). So it is never encrypted to an epoch a peer is about to supersede, and it reaches a just-added member. Resend now re-encrypts the message from the log at the CURRENT epoch (`Engine::resend`) instead of replaying its stale original bytes (which an epoch change made undecryptable); the runner's old `pending_frames` byte-cache is retired. STILL NOT covered (no per-message acks — item 4): a FOREIGN concurrent commit can still race a THIRD party's send (that sender has no pending commit of its own, so it does not defer), and gossip stays best-effort — such a message can be dropped by peers that advanced first WITHOUT the sender learning (it shows "sent" = reached a live overlay, not "failed"). Closing that needs real per-message acknowledgement (item 4), or re-sending recent own messages across every epoch advance (safe via content-addressed idempotency, but unbuilt). Manual resend is the recovery path today.

35. **Leaving a channel is LOCAL — it does not notify other members (the "ghost leaf").** `Engine::leave_channel` (right-click a channel → Leave) purges ALL local state for it: in-memory membership, the relay's buffers/cursor, and the durable group-state snapshot + message history + relay mark + learned peers (per-channel `delete_*`/`clear_channel` store methods + `Relay::forget_channel`; the transport unsubscribes the gossip topic). Because the group-state snapshot is deleted, `active_channels` no longer lists it, so a restart neither revives nor re-subscribes it. But there is NO MLS removal: the OTHER members' group state still carries this peer's leaf, so they keep encrypting to (and counting) a member who is gone. A propagated self-removal needs an MLS self-Remove PROPOSAL committed by another online member through the conflict resolver (items 5/6) — and is impossible to redeem if no one else is online — so it is out of scope. Consequence to revisit: a channel does not truly "shrink" until those ghost leaves are removed; for now leaving is a local cleanup. Also note a left channel can be RE-JOINED only via a fresh invite/key-package dance (history is gone), which is the intended behaviour.

## File / image / video attachments (feature 4)
File sending shipped, reusing the avatar blob rail. Only `FileRef` METADATA (`hash`, `size`, `name`, `mime`) travels on a `Content::File` chat message — the bytes never propagate; they move via an explicit on-demand blob fetch keyed by hash (the 1A CORE INVARIANT, generalized). The transport blob store is now durable on-disk (`FsStore` under `<data_dir>/blobs`, selected by `spawn_with_blobs`; tests/loopback keep `MemStore` — a `BlobStore` enum that derefs to the shared `iroh_blobs::Store`). `fetch_file` mirrors `fetch_blob` with the larger `MAX_FILE_BYTES` (150 MiB) cap + bao verification. Engine: `send_file`, a `file_io`/`FileEffect::FetchFile` lane, `fetch_file_if_missing`, `on_file_fetched`/`_failed`, `available_files`, `FileAvailable`. Runner: `send_file` (serve blob → `FileRef`), auto-fetch on LIVE receipt from the author, a click-to-fetch command, `file_bytes` read. App: inline `<img>`/`<video>` from a self-contained data URI, a download card for other types, a placeholder + Download button when bytes aren't held, and a composer 📎 attach (rfd). A fetch that cannot reach the sender (offline) TIMES OUT (`FILE_FETCH_TIMEOUT` = 20s) instead of hanging, and surfaces `EngineEvent::FileUnavailable` → the placeholder shows "couldn't download — sender may be offline" + a Try again button (the runner's old infinite "downloading…" was the user-reported bug). Deliberately deferred:

36. ~~**Blob GC (the big one).**~~ DONE. On-disk blob bytes are now reclaimed. iroh-blobs 0.103 reclaims ONLY via periodic GC (no targeted delete; an unprotected blob is swept on the next cycle), so the design is **protect-callback GC**, not per-blob delete: the `FsStore` runs GC every `BLOB_GC_INTERVAL` (60s) with a protect callback that reads a "keep-set"; everything else is reaped. The keep-set = `Engine::referenced_blob_hashes()` (every file hash in a live message across all channels + every cached avatar hash); the runner pushes it via `transport::set_protected_blobs` at startup, on a throttled tick (`PROTECT_REFRESH_INTERVAL_MS` = 10s), and promptly after a send / a completed fetch. `serve_blob` no longer pins (adds untagged via a dropped temp-tag); protection is solely the keep-set. So when a file's message expires (feature 1's sweep) it drops out of the keep-set and its bytes are reclaimed within ≤ one GC cycle — same for a left channel (history cleared) and orphans of any cause (self-correcting safety net). CAVEATS: (a) reclamation is EVENTUAL (≤ ~GC interval + refresh lag), not instant — there is no public on-demand GC trigger in iroh-blobs 0.103; (b) the `FsStore`+GC path is validated by build + manual run, not a unit test (GC timing makes it impractical; the keep-set logic IS unit-tested — `referenced_blob_hashes_drops_expired_files`); (c) a tiny theoretical race (a blob served/fetched in the millisecond before the keep-set refresh, if GC fired exactly then) is recoverable by re-send/re-fetch and bounded by the 60s first-GC grace. The Settings → Storage **"Clear cached files"** button drops the in-memory display cache immediately and lets the periodic GC reclaim disk shortly (the Download path is disk-aware, so on-disk files reload locally without a network fetch).

37. **Provider resolution + spoke↔spoke fetch.** A receiver fetches a file from a provider resolved by `resolve_provider(author)` — the first learned peer on a shared channel — exactly as avatars do. This works when the AUTHOR is reachable (the author serves its own blob); it does NOT cover fetching a file whose author is offline from a third peer (fetched blobs are not re-served), and `first_learned_peer` may pick a non-author peer that lacks the blob (the fetch then fails gracefully → the Download button stays). Same identity↔endpoint-mapping gap as items 14/17. "Keep until everyone has acked" reduces to "keep for the lifetime" because there are no per-message delivery acks (item 4).

38. **Inline media via a base64 data URI is heavy (so previewing is capped well below the send cap).** Images and videos render from a `data:{mime};base64,…` URI built in the GUI, and the held bytes are cloned per render — heavy. So inline preview is gated at `INLINE_RENDER_MAX_BYTES` (16 MiB) while the send cap (`MAX_FILE_BYTES`) is 150 MiB: a file between the two transfers fine but shows "too large to display" + a native Save (no giant data URI). A 16 MiB preview is still a ~21 MB string per render; a real implementation would stream from a local file / custom asset protocol and memoize, after which the preview gate could rise. Also: a fetched 150 MiB file buffers fully in memory (transport `get_bytes`) and, if previewed, again in the GUI's `file_bytes` map. Revisit alongside a streaming media path.

## Voice/video calls — media plane (`harmony-media-core`, milestone `media-core`)
The FIRST milestone toward calls landed the PURE, sans-io media-plane engine
(`harmony-media-core`): SFrame framing behind an injected `FrameProtector` trait,
MTU-bounded fragmentation/reassembly with a 12-byte LE header, a voice jitter buffer
(drop-old + loss signal), a "latest complete frame" screen buffer, per-call
roster/epoch state, and identical-ciphertext mesh fan-out. It is the message plane's
`engine` analogue (no I/O, no clock, no codec, no real crypto, no network/MLS types;
deterministic, panic-free; deps = `core-types` + `thiserror`). 12 deterministic
offline acceptance tests + a `FakeProtector`. Everything below is explicitly NOT in
this milestone (later milestones build up the rest of the call stack):

39. ~~**Real SFrame (RFC 9605) AEAD — the headline next step.**~~ DONE (milestone
    `media-sframe`, `harmony-media-sframe`). The hand-rolled AES-CTR-HMAC path was
    chosen over the `sframe` crate (its ring/OpenSSL backend fights the project's pure
    RustCrypto stack). All five RFC §4.5 suites, the §4.4.2 key schedule, §4.3 header,
    GCM + §4.5.1 CTR-HMAC AEAD; validated byte-for-byte against the RFC's Appendix C
    vectors; constant-time tag compare (`subtle`); key material zeroized. Drops into
    `media-core` via its existing `FrameProtector` trait (media-core UNCHANGED). STILL
    keyed from an INJECTED `BaseKeyProvider` — populating `base_key` from the **MLS
    exporter secret** (which retires the placeholder `Kid` model, item 41) is item 45.

40. **iroh QUIC-datagram transport for the media plane.** `media-core` emits/consumes
    opaque datagrams; nothing carries them yet. The transport milestone must verify
    iroh re-exports Quinn's RFC 9221 unreliable-datagram API (with an ALPN/stream
    fallback if not), wire `OutboundMedia` fan-out to per-recipient datagram sends, and
    feed inbound datagrams + an authenticated `sender` (the iroh endpoint id ↔ media
    `PeerId` mapping — same identity↔transport gap as message-plane items 14/17) into
    `handle_inbound`. The shell also owns the path-MTU → `max_datagram_payload` value.

41. **Epoch/KID model is a placeholder; no per-frame epoch on the wire.** `add_peer`
    carries a `Kid`, and `protect`/`unprotect` key off the engine's CURRENT epoch (the
    header carries none). So a host must advance every participant's epoch in lockstep,
    and an epoch change can strand a mid-reassembly partial (it later fails `unprotect`
    and drops — graceful, but a spurious loss). The real KID ↔ `(sender, epoch)` map and
    an on-wire epoch/key-generation marker (so mixed-epoch frames decode during a
    rekey) come with the SFrame/MLS-exporter work (item 39).

42. **Call setup / teardown / negotiation rides the message plane (unbuilt).** There
    is no call signalling: who is in the call, when it starts/ends, and the track
    layout are fed into `media-core` externally. In particular the **track-kind
    namespace is call-global** (`add_local_track` defines a `TrackId`'s wire kind for
    everyone; a peer can only RECEIVE a kind it has itself registered). Negotiated,
    per-sender track descriptions — and the whole "ring / join / leave a call" flow on
    the `AppPayload` rail — are a later milestone.

43. **Opus codec + mic/screen capture + playback live in the SHELL.** `media-core`
    deals in opaque encoded frames. Encode/decode (Opus for voice, a video codec for
    screen), capture, device selection, and playback are all out of the pure core.

44. **Quality + resilience: congestion control, DSP, NACK, adaptive jitter, PLC.** No
    bandwidth estimation / congestion control; no AEC/AGC/noise-suppression (the real
    quality gap vs Discord); no NACK retransmit for dropped screen-keyframe fragments;
    the jitter buffer is fixed-delay (not adaptive) and emits a `Loss` for the shell to
    run Opus PLC, but the PLC itself is shell-side and unbuilt. `frame_seq` is `u32`
    and wraps without special handling (a multi-day continuous stream concern only).

## Real SFrame keying + hardening (`harmony-media-sframe`, milestone `media-sframe`)
The real SFrame AEAD landed (item 39, DONE): all five RFC 9605 suites, the key
schedule, header codec, GCM + CTR-HMAC AEAD, constant-time tag compare, key zeroizing,
and a drop-in `FrameProtector` for `media-core` — validated byte-for-byte against the
RFC's Appendix C vectors. The `base_key` is still INJECTED behind `BaseKeyProvider`;
everything below is the remaining keying/hardening, explicitly NOT in this milestone:

45. ~~**MLS-exporter `base_key` population — the headline next step (closes item 41).**~~
    DONE (milestone `media-keys`, `harmony-media-keys`). The bridge derives `base_key =
    MLS-Exporter("SFrame 1.0 Base Key", "", AEAD.Nk)` (RFC 9420 §8.5 / RFC 9605 §5.2) and
    implements the §5.2 KID structure `KID = (context << (S+E)) + (sender_index << E) +
    (epoch mod 2^E)`, feeding a cached `MlsBaseKeyProvider: BaseKeyProvider`. It lives in a
    NEW crate (not in `crypto`): `crypto` gained only an opaque additive surface
    (`export_secret` returning `Zeroizing<Vec<u8>>`, `current_epoch`, `own_leaf_index`,
    `leaf_index_of`, `group_size`) and learns NOTHING of SFrame; `media-sframe` gains NO
    OpenMLS dep; `media-keys` is the only crate touching both. The per-participant KID is
    now the MLS sender-index/epoch encoding (retiring the hand-assigned label of item 41).
    STILL deferred from this milestone (see "Media key bridge follow-ups" below): the
    on-wire epoch/key-generation marker, driving `set_epoch` from the MLS epoch, and the
    runner->engine plumbing that pushes new-epoch base_keys into the provider.

46. **Per-track KID + per-track cipher suite (bandwidth optimization).** The protector
    fixes ONE construction-time suite for the whole call. RFC §4.5 explicitly allows a
    cheaper suite per stream (e.g. `AES_128_CTR_HMAC_SHA256_64` for voice, `…_GCM_128`
    for screen) to trade tag overhead for bandwidth. Needs the negotiated per-sender
    track descriptions (item 42) so peers agree which suite keys which track.

47. **Anti-replay window (RFC §7.4, §9.3).** There is currently NO replay protection:
    a captured `(KID, CTR)` ciphertext re-injected by a relaying peer decrypts again
    (the receive side is stateless w.r.t. CTR — it reads the CTR from the header). Out
    of the project threat model today (suppression/replay == liveness), but a real
    deployment wants a per-`(sender, kid)` sliding CTR window that rejects already-seen
    or too-old counters. The frame-plane `frame_seq` de-dup is NOT this (different layer,
    not authenticated as the SFrame CTR is).

48. **The §5.1 sender-keys / hash-ratchet keying scheme is NOT used.** RFC 9605 §5.1
    describes a sender-managed key ratchet (`base_key[i+1] = HKDF-Expand(HKDF-Extract("",
    base_key[i]), …)`) as an alternative to MLS keying. The project chose the MLS-exporter
    path (item 45); the ratchet scheme is deliberately unbuilt. Revisit only if a
    non-MLS media-keying mode is ever wanted.

49. **Epoch low-order-bit (E) compaction.** The MLS KID structure (item 45) folds only
    `epoch mod 2^E` into the KID so the wire KID stays small while still distinguishing
    recent epochs; choosing `E` (and the reuse/rekey-window tradeoff it implies) is part
    of the MLS-keying design, not this milestone.

50. **Verify zeroization coverage.** Derived `sframe_key`/`sframe_salt` and stored
    `base_key` bytes are wrapped in `zeroize::Zeroizing`, but this has NOT been audited
    for completeness — intermediate `Vec`s inside the RustCrypto primitives (HKDF PRK,
    HMAC/AES key schedules, the `aes-gcm` cipher state) are not under our control and may
    leave copies on the stack/heap. A real key-hygiene pass (and a decision on whether to
    care, given the keys are ephemeral per-epoch) is deferred.

## Media key bridge follow-ups (`harmony-media-keys`, milestone `media-keys`)
The bridge derives the per-epoch SFrame `base_key` from the MLS exporter, implements the
§5.2 KID structure, and provides a cached `MlsBaseKeyProvider` (item 45, DONE). It is a
PURE/offline library: it does not own the live group, advance epochs, or move bytes.
These are the wiring/hardening pieces deliberately left to later milestones:

51. ~~**Force an MLS epoch advance BEFORE sending media on any PROCESS RESTART / state
    reload — the ACTIVE half of the nonce-safety invariant.**~~ DONE (milestone
    `runner-media-assembly`). At startup the runner records every revived channel's
    epoch in `media_rekey_pending`; `ensure_media_ready` (on `start_call` / every
    `send_media`) GATES sending until that epoch advances, forcing exactly ONE
    `self_update` and returning `RunnerError::MediaRekeying` until it finalizes — so
    CTR=0 only ever rides a FRESH `base_key`. The trigger is PROCESS RESTART, NOT
    transient reconnect (`ConnectivityUp` does not populate the pending set). The
    original note follows. `media-keys` enforces only
    the PASSIVE half (`MlsBaseKeyProvider::insert_epoch` refuses to redefine an epoch's
    `base_key`), and the engine-call-keys milestone inherits it (the engine-owned provider
    keeps that guard). But the SFrame encryptor resets its CTR to 0 per `(epoch, kid)`, so
    if a process restarts / reloads a persisted group and resumes sending at the SAME MLS
    epoch with the SAME `base_key`, it replays `(key, nonce)` pairs from 0 — catastrophic
    for GCM authenticity (Böck et al., WOOT 2016). Before emitting any media frame after
    such an event the runner/engine MUST force an MLS epoch advance (e.g. a `self_update`
    commit), so a fresh epoch => fresh `base_key` => CTR 0 is safe again. CRITICAL
    SUBTLETY: the trigger is PROCESS RESTART / state reload, **NOT** transient reconnect —
    a reconnect leaves the running `SframeProtector`'s in-memory CTR intact, so
    `Internal::ConnectivityUp` is the WRONG hook; the correct one is engine/runner startup
    resuming a persisted group into an epoch at which media may already have been sent.
    Belongs to the FRAME milestone (it is meaningless until frames actually move). HARD
    requirement, NOT implemented yet. (Anti-replay on the receive side is separately item 47.)

52. ~~**Engine-owned provider + new-epoch `base_key` push.**~~ RESOLVED engine-side
    (milestone `engine-call-keys`). The engine OWNS each channel's `SframeProtector` (in
    `CallKeys` on `ActiveChannel`) and pushes the new `base_key` into it via
    `provider_mut().insert_epoch` on EVERY epoch advance (create / join / own-commit
    finalize / foreign-commit apply / restart revival) — no runner involvement for base
    keys. The owned-forwarding model was chosen over `Arc<RwLock<…>>`: `media-sframe` gained
    a generic `provider_mut`/`provider` (NOT a concrete `SframeProtector<MlsBaseKeyProvider>::
    insert_epoch`, which would cycle media-sframe -> media-keys), so `BaseKeyProvider::
    base_key`'s `-> Option<&[u8]>` borrow stays clean. STILL DEFERRED to the FRAME milestone:
    driving `media-core::set_epoch` from the MLS epoch and the media-effect lane that
    actually moves frames (see "Frame milestone" below) — `media-core`'s epoch is still
    hand-set (DEFERRED #41).

53. **On-wire epoch / key-generation marker (mixed-epoch decode during a rekey).** The
    provider looks up `base_key` by the FULL epoch `media-core` supplies; it deliberately
    does NOT resolve an epoch from a KID's low-`E` bits (across a rollover an evicted epoch
    and its replacement share those bits, so a low-bit match could return a wrong-epoch
    key). Decoding a frame produced at epoch E while the receiver has advanced to E+1
    therefore needs a per-frame epoch/generation marker on the wire (the media-plane header
    carries none today — DEFERRED #41). Until then a mid-rekey straggler fails `unprotect`
    and drops (graceful, a spurious loss).

54. **Per-track KID `context` allocation + re-`add_peer` into `media-core` on epoch
    change.** The §5.2 KID `context` field is always 0 (one logical stream per sender);
    allocating a distinct `context` per track (so a sender's voice and screen get distinct
    KIDs/keys) needs the negotiated per-sender track descriptions (DEFERRED #42/#46).
    Recomputing every peer's `Kid` when the MLS epoch advances is now DONE engine-side
    (milestone `engine-call-keys`: `derive_call_keys` refreshes `local_kid` + `peer_kids`
    on every advance); the remaining piece is feeding those refreshed KIDs into a live
    `media-core` call via `set_epoch` + re-`add_peer` — which only exists once frames move
    (FRAME milestone below).

## Frame milestone (`harmony-engine` + `harmony-transport`, blocked on #40 datagram transport)
The engine-call-keys milestone left the keys ready and the carrier unbuilt. The
engine-media-lane milestone (#56, DONE) wired `media-core` INTO the engine so frames move
through it as opaque bytes; what remains is the TRANSPORT carrier + the impure shell.

55. **RUNNER dispatch of `EngineStep.media` over a transport datagram API (the ENGINE
    half is DONE).** The engine now produces an `EngineStep.media: Vec<OutboundMedia>` lane
    (and drains `media-core`'s events/outbound into the step), but the runner does NOT yet
    consume it. The runner milestone adds a media dispatch mirroring
    `dispatch_profile_effect` / `dispatch_file_effect`: send each `OutboundMedia` over the
    NEW `harmony-transport` QUIC-datagram API (#40), mapping its `recipients` (`IdentityId`)
    → `PeerAddr` via the learned-peer address book, and feed inbound datagrams + an
    authenticated `sender` (NodeId → IdentityId) into `Engine::handle_media_inbound`, plus
    drive `Engine::tick` from `Engine::media_poll_timeout`. **HARD FLAG:** that
    NodeId↔IdentityId mapping is the transport-layer ANCHOR of the whole sender-binding
    security property (RFC 9605 §7.2, enforced in `unprotect`) — it MUST be AUTHENTICATED,
    not a self-asserted claim. Verify whether iroh's `EndpointId`/`NodeId` IS the identity
    Ed25519 key or a SEPARATE transport key needing a signed/handshake-established binding
    (same identity↔transport gap as message-plane items 14/17/40); if separate, a forged
    `sender` would defeat the binding. Do NOT ship the runner dispatch until this is proven.
    UPDATE: that gap is now resolved at the PROTOCOL level — the investigation confirmed the
    iroh `EndpointId` is a SEPARATE transport key from the `IdentityId`, and
    `harmony-attestation` (milestone `harmony-attestation`, PURE) produces the authenticated
    `EndpointId <-> IdentityId` binding. What remains is the LIVE WIRING (#59): run the
    handshake before media is trusted and resolve `sender` via `VerifiedBindings::identity_for`
    instead of any self-asserted claim. The "do not ship until proven" bar is now "do not ship
    until #59 lands." UPDATE 2 (milestone `transport-media-carrier`): the CARRIER is now BUILT
    and #59's TRANSPORT half is DONE. NOTE the carrier is per-frame QUIC STREAMS (the MoQ
    pattern), NOT RFC 9221 datagrams (#40 is effectively SUPERSEDED for media — whole frame per
    uni stream => no fragmentation). The transport now exposes `connect_media(PeerAddr,
    IdentityId)` / `send_media_frame(IdentityId, Vec<u8>)` / `subscribe_media() ->
    mpsc::Receiver<MediaInbound>` / `disconnect_media`, each connection mutually attested and
    `MediaInbound.sender` AUTHENTICATED. The RUNNER dispatch is what remains: on call start,
    resolve each call peer's `IdentityId -> PeerAddr` (learned-peer book; the address hint is
    self-asserted/liveness-only — attestation makes it safe) and `connect_media`; dispatch
    `EngineStep.media`'s `OutboundMedia.recipients` via `send_media_frame`; feed
    `subscribe_media` -> `Engine::handle_media_inbound(channel, sender, frame, now_ms)` with the
    ATTESTED `sender`; drive `Engine::tick` from `Engine::media_poll_timeout`; set the engine
    `MediaConfig.max_datagram_payload` LARGE (no fragmentation); and the ACTIVE nonce-safety
    (force an MLS epoch advance on PROCESS RESTART, not transient reconnect — #58) gating
    `send_media`. UPDATE 3 (milestone `runner-media-assembly`): **DONE.** The runner now
    dispatches `EngineStep.media` via `send_media_frame` (`dispatch_media`, fire-and-forget),
    feeds `subscribe_media` -> `handle_media_inbound` with the attested `sender` (channel
    attributed by sender membership — single-active-call mode), establishes/​tears down per-call
    media connections over the connectivity lifecycle (`start_call`/`end_call`, per-tick roster
    diff, `ConnectivityUp` re-establish), drives `tick` from `media_poll_timeout`, sets
    `EngineConfig.media_max_datagram_payload` = 1 MB, and enforces the ACTIVE nonce-safety gate
    (#51/#58). The media plane is now END-TO-END functional — only capture/codec/playback
    (#43/#57) remain. See CLAUDE.md "Runner media assembly".

56. ~~**`media-core` `MediaEngine` integration fed by `call_keys`.**~~ DONE (milestone
    `engine-media-lane`). The per-channel `MediaEngine` now OWNS the engine's
    `SframeProtector` (it takes the protector by value — so `CallKeys` holds the
    `MediaEngine`, not a bare protector; `media-core` gained additive `protector`/
    `protector_mut`/`local_kid`/`set_local_kid` accessors rather than the sketched
    `insert_epoch`, to stay generic and avoid a media-core→media-keys cycle).
    `derive_call_keys` drives `set_epoch` from the MLS epoch and re-`add_peer` /
    `remove_peer` (with each member's new-epoch KID) from live membership on every advance
    (closing the hand-set epoch of #41 and the re-`add_peer` of #54, ENGINE-side).
    `send_media` / `handle_media_inbound` move opaque frames, with a staleness guard
    (`MediaKeysStale`) refusing a superseded-epoch send. Still single-epoch on the wire (a
    mid-rekey straggler drops — #41/#53), and the carrier (#55) + capture/codec (#57) are
    still unbuilt.

57. **Capture / codec / playback impure shell — VOICE is now LIVE end to end (M1 + M2 + M3).**
    With the carrier (#55) and runner assembly (`runner-media-assembly`) landed, the media plane
    is END-TO-END functional: real SFrame-encrypted frames move engine → attested QUIC stream →
    engine → event. M1 (milestone `media-io`, crate `harmony-media-io`) turns PCM (`&[i16]`) <->
    opaque Opus bytes (`Vec<u8>`) via a stateful `VoiceCodec` (`OpusVoiceCodec` = real libopus,
    48 kHz/mono/VoIP @ 24 kbps, encode/decode/PLC-conceal), defines the `AudioSource`/`AudioSink`
    device seam, and ships deterministic synthetic backends (`ToneSource`/`RecordingSink`, behind
    `test-util`). M2 (milestone `runner-media-loop`) WIRED that codec into the runner behind an
    injected `MediaBackend`/`DynMediaBackend` seam (`Runner::spawn_with_media`, `None` = unchanged
    `Runner::spawn`): a 20 ms capture tick pulls mic PCM -> Opus-encode -> `send_media` on
    `CALL_VOICE_TRACK`, and inbound `MediaFrame`/`MediaLoss` are decoded/concealed into the call's
    playback sink. ~~M3 — real cpal audio capture/playback + the app Call UI + live two-process
    bring-up.~~ DONE (milestone `media-live`): the new crate `harmony-media-cpal` provides REAL
    default-mic/speaker backends (`CpalBackend: MediaBackend`) — the `cpal::Stream` is `!Send`, so
    each source/sink runs the stream on a DEDICATED `std::thread` and hands the runner only a Send
    `rtrb` ring end + stop flag + `JoinHandle`; format/downmix/upmix conversion + ring pumping are
    unit-tested headlessly, the device path by the manual bring-up checklist (CI has no audio). The
    runner gained a local self-monitor (`start/stop_self_test`, "hear myself", no network) and
    per-call `CallStats` (frames/bytes sent+recv, decode_errors) + an INFO heartbeat. The app
    injects `CpalBackend` with a shared mute `Arc<AtomicBool>` and adds a channel-header
    Call/Mute/End control + a Settings audio self-test toggle. Two-person voice is now LIVE on
    macOS with headphones. STILL UNBUILT (so #57 stays OPEN): the SCREEN video codec (#67), plus
    the call-quality/scale follow-ups split out below — N-party PCM MIXING (#68), AEC/AGC/
    noise-suppression (#69), and adaptive jitter / clock-drift handling (#72). (Device selection
    #70 + non-48 kHz resampling #71 + device-change recovery are DONE in `media-live-robustness`;
    mid-call hot-swap + cross-OS remain, #73.) The shell ultimately rides the runner (DEFERRED
    #43). Per-track context allocation (#54) and the on-wire epoch/generation marker (#41/#53) remain.

58. ~~**ACTIVE nonce-safety wired to PROCESS RESTART (not transient reconnect).**~~ DONE
    (milestone `runner-media-assembly`). The engine-media-lane milestone added the
    PASSIVE/send-side half (`MediaKeysStale` + the provider redefine-guard); the runner now
    adds the ACTIVE half: at startup it marks every revived channel pending in
    `media_rekey_pending`, and `ensure_media_ready` forces ONE `self_update` and refuses
    `send_media` (`MediaRekeying`) until the epoch advances — so CTR=0 only ever rides a
    FRESH key. It is keyed to PROCESS RESTART (the startup revival), NOT
    `Internal::ConnectivityUp` (reconnect keeps the running protector's CTR — the wrong
    trigger, deliberately not hooked). Still cross-references the on-wire epoch/generation
    marker (#53), which is what would let a mid-rekey straggler decode instead of dropping.

## Endpoint↔Identity attestation follow-ups (`harmony-attestation`, milestone `harmony-attestation`)
The PURE protocol + `VerifiedBindings` store + the identity-crate `AttestationSigner` landed
(domain-separated Ed25519 challenge-response binding a transport `EndpointId` to an
`IdentityId`, closing the RFC 9605 §7.2 sender-auth gap at the protocol level). It is a
sans-io library: it runs no connections and moves no bytes. The wiring is deliberately left to
the datagram milestone:

59. ~~**LIVE attestation wiring.**~~ DONE. TRANSPORT half landed in
    `transport-media-carrier`; the engine/runner FEED landed in `runner-media-assembly`: the
    runner feeds `subscribe_media`'s ATTESTED `sender` straight into
    `Engine::handle_media_inbound` (the engine's §7.2 binding then drops a non-roster sender)
    and routes `OutboundMedia` recipients over the cached attested media connections — it never
    trusts a self-asserted media `sender` (the carrier's attestation is the anchor). Original
    note follows. The transport now runs the `AttestationHandshake` on EACH
    media connection BEFORE any frame: over a `MEDIA_ALPN` control bi stream (NOT the direct
    ALPN — media attestation rides the media connection), shuttling
    `HandshakeOut::Challenge`/`Attestation` as length-prefixed postcard bytes, feeding the
    connection's authenticated `remote_id()` in as the peer endpoint id, and drawing the
    challenge from a real CSPRNG (`EndpointChallenges`, iroh's RNG). It populates a LIVE
    transport-owned `VerifiedBindings` from successful handshakes, tags each `MediaInbound` with
    the attested `sender` (== `identity_for(remote_id())`), and `forget_endpoint`s on
    disconnect / accept-loop exit. `connect_media` additionally checks the attested identity ==
    expected (`MediaIdentityMismatch` on a wrong/stale/spoofed address). What REMAINS is the
    ENGINE/RUNNER feed (part of #55's runner dispatch): gate `Engine::handle_media_inbound` on
    the attested `sender` (the carrier already hands the runner the attested identity, so the
    runner passes it straight through — drop on a non-roster sender), and route `OutboundMedia`
    recipients via the cached media connections. **HARD FLAG (still live):** this REPLACES trust
    in the self-asserted `KxEnvelope` reply-to for MEDIA-identity purposes — the
    `IdentityId`↔endpoint association is AUTHENTICATED only via attestation, and the runner must
    NOT trust a self-asserted media `sender`. The carrier already guarantees this; the runner
    must not undo it.

60. **Per-connection validity / re-attestation on rotation.** The binding is valid for the
    CONNECTION's life ONLY: an endpoint-key rotation (reconnect on a new transport key, e.g.
    `internet`-mode dial-by-`EndpointId` after an IP/port change) requires a FRESH handshake.
    `VerifiedBindings::record` already permits an identity to re-bind to a new endpoint (it
    drops the old one), but the runner must actually RE-RUN the handshake on reconnect and
    `forget_endpoint` the dead one — do not carry a stale binding across a transport-key change.

61. **Attestation message versioning / negotiation.** `ATTEST_DOMAIN` carries a `v1` token but
    there is no version negotiation: both peers assume v1. A future scheme change (different
    message layout, a second factor, a longer challenge) needs a negotiated version, since a v1
    verifier silently fails a v2 attestation (the signed bytes differ). Bump the domain token
    and add negotiation when the construction next changes.

## Transport media carrier follow-ups (`harmony-transport`, milestone `transport-media-carrier`)
The per-frame-stream, mutually-attested media carrier landed (`MEDIA_ALPN`,
`connect_media`/`send_media_frame`/`subscribe_media`/`disconnect_media`, the live
`VerifiedBindings`). Explicit OPTIMIZATIONS / simplifications left for later (NOT now):

62. **Voice → QUIC-datagram hybrid.** Every frame currently rides its own uni STREAM (great
    for screen keyframes — whole frame, no fragmentation). Small, frequent voice packets could
    instead ride RFC 9221 unreliable datagrams (lower per-frame overhead than stream setup),
    keeping streams for screen. A possible later tuning, NOT this design.

63. **Seq/track-aware stale-stream reset.** The bounded-in-flight FIFO (`MEDIA_MAX_INFLIGHT_STREAMS`)
    resets the OLDEST stream blindly. A smarter policy would reset a SUPERSEDED frame's stream
    (e.g. an older screen frame once a newer keyframe is queued) — but the transport must not
    parse ciphertext, so this needs an OPAQUE staleness/seq hint passed on `send_media_frame`
    that the transport can act on without reading the frame.

64. **Collapse to ONE bidirectional connection per pair.** Today A<->B media uses TWO
    connections (A dials B, B dials A), one per direction. Collapsing to a single bidirectional
    connection per pair needs simultaneous-dial dedup (both peers dial at call start; pick one
    connection deterministically, e.g. lower `EndpointId` wins) and re-attestation only once.

65. **Congestion control beyond crude in-flight bounding.** The only backpressure is the
    per-peer in-flight stream cap (reset oldest). No bandwidth estimation, no adaptive bitrate,
    no pacing — a real call wants congestion control (and ties into the DSP/codec shell, #44).

66. **Re-attestation on reconnect (the runner's job, pairs with #60).** A media connection's
    binding is per-connection; an `internet`-mode endpoint-key rotation (IP/port change → new
    `EndpointId`) needs `connect_media` re-run (fresh handshake) and `disconnect_media` of the
    dead one. The carrier supports this (`record` permits identity→new-endpoint rebind); the
    runner must DRIVE it on reconnect, not carry a stale media connection.

## Live audio follow-ups (`harmony-media-cpal` + runner/app, milestone `media-live`)
Real cpal mic/speaker backends + the in-app Call/Mute/self-test UI landed; two-person voice is
LIVE on macOS (headphones). These are the call-quality / scale gaps deliberately left for later
(they are why #57 stays OPEN until at least the screen codec ships):

67. **Screen / video codec (the remaining half of #57).** Only VOICE is live. A screen-share
    track (`CALL_SCREEN_TRACK` exists on the wire, used by tests) has no capture/encode/decode
    path. The media plane already carries a "latest complete frame" screen receive policy and
    whole-frame QUIC streams sized for keyframes; what is missing is a real video codec
    (capture + encode + decode + render) in the shell. #57 stays open until this lands.

68. **N-party PCM mixer (group voice).** The runner decodes ONE decoder per remote sender and
    plays each straight to the sink — fine for 2-person (exactly one remote stream). With 3+
    speakers the streams interleave-garble the one output. A group call needs a PCM mixer
    (sum + limit the decoded mono streams per playout slot) before the sink, plus per-sender
    gain / a talker indicator. Until then a call is 2-person; a 3rd speaker is undefined.

69. **AEC / AGC / noise-suppression (the real quality gap vs Discord).** The bring-up assumes
    HEADPHONES because there is no acoustic echo cancellation, automatic gain control, or noise
    suppression. Without headphones the far end's audio loops back through the mic. A DSP stage
    (e.g. a `sonora`/webrtc-audio-processing-style pipeline) between capture and encode — and
    decode and playback — is the headline quality follow-up. Ties into #44/#65.

70. ~~**Device-selection UI (default device only).**~~ DONE (milestone `media-live-robustness`).
    `media-cpal` exposes `input_devices()`/`output_devices()`, `CpalAudioSource`/`Sink` take a
    `device: Option<String>` (open by name, else default), and `CpalBackend::new(muted, devices:
    Arc<Mutex<DeviceSelection>>)` reads the CURRENT selection at each call start. The app's serde
    `Settings` gained `input_device`/`output_device` (`#[serde(default)]`) and Settings → Audio
    has two device dropdowns ("System default" + enumerated names) that update the shared selection
    AND persist. Selection applies on the NEXT call start (mid-call hot-swap deferred — see #73).

71. ~~**Non-48 kHz resampling.**~~ DONE (milestone `media-live-robustness`). `crates/media-cpal/
    src/resample.rs` resamples each device's native rate to/from the codec's 48 kHz with `rubato`
    (`=3.0.0`, `default-features = false` — the cheap polynomial cubic resampler) on the RUNNER
    thread (the realtime callback + ring now carry native-rate samples); capture is fixed-OUTPUT
    (exactly 960 at 48 kHz/call), playback fixed-INPUT (960 in → native out). A 48 kHz device is
    an EXACT passthrough (rubato skipped). FIXED-ratio (no clock-drift correction — that is #72).

72. **Adaptive jitter buffer / clock-drift handling.** The voice jitter buffer is fixed-delay
    (`MEDIA_VOICE_TARGET_DELAY_MS`), and two machines' audio clocks drift, so over a long call
    the playback ring slowly under/overruns (a silence/drop). The `media-live-robustness`
    resampler is FIXED-ratio (it makes the device meet 48 kHz; it does NOT track ring fill), so
    drift is still uncorrected. cpal exposes no rate control here; a proper fix tracks the fill
    level and resamples (or drops/duplicates) to hold latency (rubato's async/drift resamplers).
    Crude overflow=drop / underrun=silence is the current floor — acceptable for bring-up, logged.

73. **Mid-call device hot-swap + cross-OS.** Two robustness gaps remain after
    `media-live-robustness`. (a) A device SELECTION change (Settings) applies only on the NEXT
    call start — the `CpalBackend` reads the selection at `capture()`/`playback()`, so an in-call
    switch needs tearing down + rebuilding the live source/sink (a device that DISAPPEARS mid-call
    IS recovered — the device thread rebuilds, falling back to default — but a deliberate picker
    change is not). (b) The backend is macOS-first; while cpal is cross-platform, the device path
    is only validated on macOS (the bring-up checklist) — Linux/Windows want their own bring-up.

74. **Channel call-presence is approximate + in-session unread (UI milestone).** Active-call
    state and the participant count are folded app-side from the propagated `Content::Call`
    Join/Leave signals (runner emits Join on `start_call`, Leave on `end_call`/leave). This is
    accurate for the normal path but APPROXIMATE: a peer that crashes without sending a Leave
    would linger in the count — mitigated (not eliminated) by evicting an identity from every
    call set on a `PresenceChanged{online:false}`. A truly authoritative count would need
    media-plane presence (heartbeats on the attested carrier) rather than message-plane signals.
    Separately, the rail's UNREAD badge is IN-SESSION only — it resets on restart because no
    per-channel last-read marker is persisted (the store has no read-state). Persisting a
    last-read logical clock / message id per channel would survive restarts; deferred. The grey
    "started a call" / "Call ended" feed lines are derived from the same fold, so only the
    call-OPENING join and call-CLOSING leave surface (interior join/leave are silent — the chosen
    start/end verbosity). Per-joiner "X joined the call" lines are deferred.
