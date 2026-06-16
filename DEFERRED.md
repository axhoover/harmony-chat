# Revisit-before-real-use list
These are the deferred items, roughly in order of how much they'd bite. None block a prototype; all matter before anyone relies on it.

## Security / correctness

1. Unaudited crypto, top to bottom. OpenMLS itself is reference-quality, but your envelope encryption, the identity↔MLS binding, the conflict resolver, and the relay framing are all bespoke and unreviewed. Nothing here has had an adversarial eye. This is the headline caveat.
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
15. Scope-out UI: member list, emoji picker (an insertion UI), file/image messages, voice/video, and profile-picture upload are not implemented (the latter two appear as visibly-disabled "coming soon" affordances). Markdown + emoji-shortcode RENDERING is now done (item 18); a shortcode *picker* is still not.
16. GUI is not integration-tested. Only the pure bits are unit-tested (settings round-trip, deterministic colour-from-identity, connection-string codec); the rendering/wiring is validated by building + launching, not by an automated UI harness (consistent with item 9's philosophy).
17. Presence is SELF-ONLY. The UI shows a per-channel online/offline dot for THIS client (driven by `EngineEvent::ConnectionChanged` off the transport's live gossip-neighbour watch). Per-member presence ("is Bob online") is NOT implemented: the iroh endpoint key is deliberately unbound from the MLS identity (CLAUDE.md "two keys"), so it would need an identity↔transport mapping or a new presence/heartbeat app frame. Design separately before building.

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
