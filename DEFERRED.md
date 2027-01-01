# Revisit-before-real-use list

Deferred items, roughly in order of how much they'd bite. None block the prototype;
all matter before anyone relies on it. Numbering is stable — other items (and former
code comments) cross-reference these numbers, so DONE items are kept as one-line stubs
rather than renumbered. Shipped-feature design rationale lives in
[ARCHITECTURE.md](ARCHITECTURE.md).

> **Names in older "Shipped" notes.** Protocol v12 merged `Content::Text` / `File` / `Mention` /
> `Reply` into one `Content::Post`, replaced every `Engine::send_*` / `RunnerHandle::send_*` chat
> method with `send_op`, and moved the app folds (`fold_reactions`, `fold_custom_emoji`,
> `fold_revisions`, `unread_after`) into the `harmony-model` crate. Notes below that name the old
> items describe the behaviour, which is unchanged; see CLAUDE.md for the current names.

## Security / correctness

1. **Unaudited crypto, top to bottom (the headline caveat).** OpenMLS itself is
   reference-quality, but the envelope encryption, the identity↔MLS binding, the conflict
   resolver, the relay framing, the SFrame media keying, and the endpoint↔identity
   attestation are all bespoke and have had no adversarial review.
2. **Plaintext MLS handshakes leak membership metadata.** `PURE_PLAINTEXT_WIRE_FORMAT_POLICY`
   makes commit epochs visible (which keeps conflict detection clean), so any relaying peer
   sees who joined/left which channel and when — not message contents. Fix: encrypt handshakes
   once ordering carries epoch metadata.
3. **The lurker catch-up gap.** A peer that joins, never sends, and goes offline can't catch up
   beyond the 3-day TTL (implicit-ack GC prunes a sole originator's buffer). Decide whether
   "lurkers miss history" is acceptable; if not, this needs explicit acks or a different GC rule.
4. **Suppression / malicious reordering are out of the threat model.** A buffering peer that
   silently withholds frames costs only liveness, and there's no detection. Fine for
   trusted-ish groups, not adversarial ones.
5. **DOCUMENTED (the "exactly one inviter" / single-concurrent-commit invariant).** Written
   down as a system-wide invariant in CLAUDE.md ("System-wide invariant: AT MOST ONE concurrent
   commit per channel"): the engine `CommitInFlight` gate, the resolver's two-competitor
   tie-break, and KeyExchange's single-inviter add/Welcome flow all lean on it; do not build a
   multiple-concurrent-commit feature without first solving #6. Now STATED (not newly enforced
   beyond the existing gates); the actual multi-commit healing remains #6.

## Robustness / scale

6. **Multi-commit partition healing / same-epoch fork detection (mostly DONE by (d) below, 2026-12-26).**
   Two subgroups that each build several commits during a real partition won't reconcile — only single
   concurrent commits converge. The unifying gap is that a peer cannot detect it is on a DIVERGENT branch
   that shares the same epoch NUMBER as the canonical one: catch-up keys off the epoch number, so a
   wrong-branch-same-number peer never triggers it and silently drops the canonical traffic. Two
   residuals reduce to this one missing primitive (fork detection — comparing a predecessor /
   confirmed-transcript / ratchet-tree hash, not just the number):
     - **(a)** the original multi-commit partition (two subgroups, several commits each);
     - **(b) HIGH-1 window residual** — a passive peer whose `passive_settle_window_ms` closes BEFORE the
       min-hash winner arrives applies the loser (reachable by ordinary latency, not just suppression);
       see `EngineConfig::passive_settle_window_ms` and `Engine::resolve_passive_settle`;
     - **(c) DONE — restarted-committer divergence.** A commit staged before a restart used to be
       discarded on revive (the MEDIUM-1 un-wedge), so a peer whose commit the network had already
       applied could mint a different E+1′ — and could never process its own commit when catch-up replayed
       it (OpenMLS refuses a member's own commit; that error aborted the batch). Now the engine saves a
       `PendingCommitRecord` (commit bytes, intent, Welcome + its host route) in the SAME store transaction
       as the group-state entries that hold the commit staged, and `Engine::new` RESUMES it: the first
       `tick` re-broadcasts it and restarts its settle window (as if we had been offline), and our own
       commit replayed back by catch-up finalizes it (`CryptoError::OwnCommit` → `OwnCommitConfirmed`).
       Residual: a state with a staged commit but no readable record (a corrupt store) is still discarded,
       with the old fork risk; and a resumed commit that meets a competitor resolves by the usual hash
       tie-break, so a competitor the network finalized while we were down is the (b)/late-arrival case.
     - **(d) DONE (2026-12-26, docs/sync-model.md R18) — fork detection and healing.** Two sides at the
       same epoch number are told apart by the MLS epoch authenticator (the simulator's P1 check), and a
       device that receives a commit for an epoch it already left checks it at a durable FORK POINT (the
       group state as that epoch began, kept for the last 4 epochs and at most 3 days, table
       `fork_points`) and, if it wins that epoch (the smaller hash),
       rolls back and replays it; the winning side's later commits follow by catch-up. This heals (a)
       and (b) when the split is found within that window AND the side rolled back only refreshed keys:
       a rollback never undoes a change of members, roles or settings (security review: any seated
       member could grind an old-epoch commit). Residuals: such a split, or an older one, stays split;
       the relay folder's pick is never overturned (F9 residual); a call during a switch has no media
       keys until the epoch number passes the old side's; up to 4 epochs' secrets stay on disk for up
       to 3 days of running.
7. **DONE (A3, blob-ify)** — Gossip's ~4 KiB frame cap. A chat message whose framed bytes would
   exceed the cap can't be broadcast live, so an over-cap message now rides the SAME proven
   iroh-blobs rail as a file (Discord-style): the app sends a long paste as a `message.txt`
   attachment (`send_file`) instead of inline, with a subtle "Long message sent as a file."
   notice, and the engine HARD-GUARDS the boundary — `send_content` rejects any content whose
   postcard size exceeds `MAX_MESSAGE_CONTENT_BYTES` (3072, conservatively under ~4 KiB to leave
   MLS + AppEnvelope + relay framing headroom) with `EngineError::MessageTooLarge`, consuming no
   clock tick / ratchet generation / local echo. LIMITS: a long message becomes a download (no
   inline-text-file rendering yet — a possible enhancement); a mention-heavy message that is
   still over-cap loses its structured mentions (it goes out as a plain .txt). The considered
   alternative — transport-level fragmentation/reassembly (A1) — was deliberately NOT taken: it
   would add new protocol to the unaudited, security-sensitive transport for marginal benefit,
   whereas A3 reuses the proven send_file / FileRef / on-demand-fetch path with ~zero new wire
   surface. *files* were already handled out-of-band via iroh-blobs (feature 4).
8. **DONE (offline invites).** An invite lists the inviter plus up to 3 other members; the joiner
   asks one at a time and keeps trying (durably, across restarts) until one admits it, and the
   admitter keeps the Welcome in a durable mailbox until it is delivered (7 days). See CLAUDE.md
   "Offline invites". Residual limits: (a) the join needs the joiner and SOME listed member online at
   the same time; there is no always-on peer to hold a KeyPackage for later. (b) The link reveals up
   to 4 members' transport endpoint ids (not identities) to whoever holds it. (c) Contacts are the
   inviter's recently learned peers, not a liveness-ranked list. (d) If the member that admitted the
   joiner goes offline for good before delivering the Welcome, the joiner's leaf is seated but unused
   until someone removes it; nothing detects this yet. (e) The Welcome is still released only after the
   30 s settle window.
9. **Runner is network-tested only.** Its correctness rests on loopback integration tests, not a
   deterministic suite (correct for an I/O shell, but thinner coverage than the core).
10. **Passkey unlock is still a stub (password and OS-keychain "stay signed in" are real).** The
    platform-passkey path (`PlatformPrfEvaluator`) returns `UnsupportedFactor`. A synced passkey needs
    an associated domain and a signed build, so it waits for packaging (docs/identity.md §6.4). In
    identity v2 a passkey would only unlock the local keystore; linking carries an account to a new device.
11. **DONE (identity v2, docs/identity.md)** — accounts with per-device keys and MLS leaves, device
    linking and revocation, a recovery phrase with KERI-style pre-rotation. Residual limits: #109–#112.

## GUI (`harmony-app`)

12. **Profile propagation works, with one caveat.** A signed `ProfileRecord` rides the
    `AppPayload` rail, is verified + cached durably, and re-announced on edit/join/new-member.
    CAVEAT: announces are buffered for catch-up only best-effort, so a brand-new joiner relearns
    a profile via the on-new-member re-announce or the author's next edit, not reliably via
    history pull (the same lurker gap as item 3). The durable guarantee is the persisted cache.
13. **DONE** — theme `System` auto-detects OS appearance via the webview's `prefers-color-scheme`.
14. **Manual peer bootstrap only (no discovery directory).** First contact is a copy-pasted
    connection string or a `harmony://join/…` invite link pasted into the Join box. The endpoint
    key is persisted, so connection strings survive a restart and the runner auto-reconnects its
    learned peers (`ChannelPeerStore`). Still deferred: a discovery / key-package directory for
    offline first contact, and `local`-mode reconnect (no discovery there).
15. **DONE (messaging-UX M2)** — emoji-shortcode insertion PICKER. Typing `:<partial>` in the
    composer pops the SAME autocomplete the @-mention picker uses (generalized into one
    two-trigger menu — see the shared-autocomplete note in CLAUDE.md); selecting a row inserts
    the unicode GLYPH (self-contained — the message stays a plain `Content::Text`, renders even if
    a peer's `emojis` table differs). Inline `:shortcode:` RENDERING (#18) is unchanged and coexists.
    LIMITS (mirroring the @-mention trailing-token limits, items 87-88): the `:` must sit at a WORD
    BOUNDARY (so `http://`, `12:30`, `word:x` never trigger) and is TRAILING-TOKEN ONLY (no
    mid-message caret tracking); a partial under `EMOJI_MENU_MIN_CHARS` (2) does NOT open the menu
    (there are ~3700 emoji), and matching is PREFIX-only on the shortcode (no fuzzy / substring).
    (Rendering, profile pictures, the member list + presence, file/image/video attachments, and
    SCREEN SHARE (M1, macOS — items 67/80-84) all shipped.)
16. **GUI is not integration-tested.** Only the pure bits are unit-tested (settings round-trip,
    colour-from-identity, connection-string codec); the rendering/wiring is validated by building
    + launching (consistent with item 9).
17. **DONE** — per-member presence over an ephemeral heartbeat (online/offline/unknown dot,
    staleness sweep); since protocol 11 it rides the signal lane, not the MLS app rail. (See
    ARCHITECTURE.md.)

## Markdown rendering (`harmony-app`, display-only)

18. **Markdown + emoji rendering shipped** as a pure view-time transform (wire stays plain
    `Content::Text`). GFM **tables** and read-only **task lists** now render too (display-only:
    `Options::ENABLE_TABLES` + `ENABLE_TASKLISTS`; a table → `Block::Table { aligns, head, rows }`
    with per-column `Align`; a `- [ ]`/`- [x]` item leads with an `Inline::TaskMarker(bool)` →
    a disabled checkbox). Still deferred: **footnotes** (pulldown-cmark option left disabled; such
    input degrades to readable text), and per-message render-tree memoization if profiling later
    shows re-parse cost. (Inline images now ride the file-attachment rail.)

## Structured @-mentions (`harmony-app` / `core-types`, milestone M1 of the messaging-UX phase)

Shipped: a new `Content::Mention { text, mentions: Vec<IdentityId> }` wire variant (postcard index
3, appended after Text/File/Call), captured at COMPOSE time from the autocomplete SELECTION (exact
ids, never fuzzy name-matching), so "you were mentioned" is reliable even with duplicate display
names. The receive path is unchanged (it rides `AppPayload::Chat(Message)` like any chat). Render
resolves each id → CURRENT display name at view time and highlights `@Name`; a message mentioning
US flags its line "mentioned you". The composer autocomplete (trailing-token detection, keyboard +
mouse nav, prefix narrowing, insertion) is factored as REUSABLE pure helpers + menu for the emoji
picker (M2) and reactions (M3) to extend.

87. **Mention insertion is TRAILING-TOKEN ONLY (no caret tracking).** `active_mention_query` detects
    an `@<partial>` only at the END of the draft; you cannot pop the autocomplete by editing in the
    MIDDLE of an already-typed message (the menu won't open mid-string, and a multi-word display
    name only narrows up to its first space). Mid-message insertion wants real caret/selection
    tracking from the textarea (a `selectionStart` read), deferred.
88. **A rename DESYNCS the highlight, never the notification.** The captured `IdentityId`s are
    authoritative, so "mentioned you" stays correct forever. But the visual `@Name` highlight
    resolves id → CURRENT name at display time and matches the LITERAL `@Name` text the author
    typed; if that member later renames, the old `@OldName` text no longer matches their new name
    and the highlight drops (the line is still flagged for the mentioned user via the id). Storing
    the name→id span offsets on the wire would fix the highlight; deliberately not done in M1.
89. **No persisted mentions inbox / badge.** "Mentioned you" is a live, per-line visual flag only —
    there is no aggregated "your mentions" view, no per-channel mention badge/count, and no
    notification that survives a restart (the flag re-derives from the log each render, so it
    persists, but there is no dedicated unread-mentions surface). A mentions inbox + badge is future
    work.

## Message reactions (`harmony-app` / `core-types` / `engine` / `runner`, milestone M3 of the messaging-UX phase)

Shipped: a new `Content::Reaction(Reaction { target, emoji: EmojiRef, op: ReactionOp })` wire variant
(postcard index 4, appended after Text/File/Call/Mention) that rides `AppPayload::Chat(Message)` exactly
like `Content::Call`, so it inherits the content-addressed id, local echo, defer-behind-pending-commit,
store-and-forward, AND the author==MLS-sender binding for free (`Engine::send_reaction` /
`RunnerHandle::send_reaction` are the only new send plumbing; the receive path is unchanged — the engine
never folds or interprets a reaction). Every `(target, emoji, reactor)` key is SINGLE-WRITER, so the app
fold (`fold_reactions`) converges with NO conflict resolution: process the ordered log, Add inserts the
reactor, Remove removes, last op per key wins; per-emoji chips (count + reacted-by-me highlight + reactor
tooltip) hang under each message, and clicking a chip toggles your own reaction. The react picker reuses
M2's pure `filter_emoji_candidates` (as a click-only popover). `EmojiRef` is the abstraction reactions key
off, ready for a custom-emoji append (item 90).

90. **Custom (uploaded) emoji: SHIPPED as a channel-shared set.** A member adds an emoji from the react
    picker (“＋ Add emoji”; the file name becomes `:name:`); it is a logged framed `Content::Emoji` and the
    image a blob the others auto-fetch. It works in reactions (`EmojiRef::Custom`), in the react picker, in
    the composer's `:` autocomplete, and as `:name:` in message text (display-only substitution). The
    adder can remove it (× in the picker). STILL DEFERRED: (a) a RENAME UI (the name comes from the file
    name); (b) LATE JOINERS see the set only as far as their history reaches (the set is folded from the
    log, so it shares the late-joiner/expiry history gap; uses in reactions still render because they are
    self-describing, but `:name:` in text stays literal); (c) no moderation beyond "only the adder removes"
    (there are no channel roles); (d) a custom name equal to a built-in shortcode never replaces the
    built-in in text; (e) an older peer DROPS a message carrying `EmojiRef::Custom` (nested variant on the
    legacy rail) — accepted under the refresh rule, with `PROTOCOL_VERSION` bumped.
91. **Reaction catch-up shares the lurker gap; a pre-M3 peer silently drops reactions.** Reactions ride
    store-and-forward like chat, so an offline peer replays them and reconstructs IDENTICAL counts —
    subject to the SAME lurker gap as chat (items 3 / 12). And a peer running a build older than M3 cannot
    decode the new `Content`/`EmojiRef` variant (postcard unknown variant → a `Serialization` error → the
    frame is dropped); the receive ratchet is persisted BEFORE decode, so that peer stays in sync and just
    won't SEE the reaction — accepted forward-compat, consistent with item 33.
92. **No per-reaction send-status UI.** Unlike a chat send, a reaction never shows "sending…" / "not
    sent" / Resend (it is classified as not-`is_chat`, so it neither greys nor counts as unread); a
    reaction whose frame fails to reach a live overlay is simply not reflected on peers until re-sent. A
    failed-reaction affordance is deferred — toggling again re-sends, which is the v1 recovery.

## Epoch-change awareness (`harmony-engine` / `harmony-app`, milestone M4 of the messaging-UX phase)

Shipped: while a channel's MLS epoch is in flux, a chat send is DEFERRED and auto-flushed at the
converged epoch, and the composer shows a non-blocking "Syncing…" indicator. The engine already
deferred-and-flushed a send behind our OWN pending commit (item 34); M4 extends the SAME
`pending_sends` queue + epoch-advance flush to ALSO cover the BEHIND case (a peer committed and we
have not caught up). "Behind" is DERIVED, not a stored flag: a new `witnessed_epoch` map records the
highest epoch seen on any inbound frame's cleartext framing, and `is_behind = witnessed > current`,
so it SELF-CLEARS the instant an applied commit closes the gap (the existing flush at the
Applied/Won/Lost/finalize sites then succeeds; a multi-epoch gap re-queues and the next applied
commit retries). `is_syncing = has_pending_commit || is_behind` drives a FLIP-ONLY
`EngineEvent::SyncStateChanged { channel, syncing }` (modelled on `SpeakingChanged` — emitted only
on a state change, never per frame); the app toggles a per-channel `syncing` set and the composer
shows a pill (the textarea + Send stay fully usable — a queued send rides the normal "sending…"
path). The honest limits are folded into item 34 (best-effort vs. rapid re-rekey; unbounded-behind;
the cleartext-epoch trust boundary).

## Reply to messages (`core-types` / `engine` / `runner` / `harmony-app`)

Shipped (2026-06-19): Signal/Discord-style quoted replies. A new `Content::Reply { reply_to:
MessageId, text, mentions: Vec<IdentityId> }` wire variant (postcard index 6, appended after
Unknown=5) — the FIRST production use of the Compat-M2 framed path: as a NEW top-level variant it
rides `KIND_CHAT_EXT` (`CONTENT_KIND_REPLY`=0, the first entry in the previously-empty
`decode_framed_content` registry), NOT legacy `KIND_CHAT`, so a pre-Reply peer rebuilds it as the
`Content::Unknown` "unsupported message" placeholder instead of dropping the frame. `encode_chat_body`
branches a `Content::Reply` onto the framed path; the receive path is otherwise unchanged (a decoded
reply flows through `process_live`'s Chat arm, so the content-addressed id, author==MLS-sender binding,
local echo, store-and-forward, and disappearing-message window all apply for free). `Engine::send_reply`
/ `RunnerHandle::send_reply` / `Command::SendReply` are the only new send plumbing. App-side: a ↩ hover
affordance beside the ☺ react button sets a `replying_to` draft (a banner above the composer); the feed
renders a quoted preview (author + one-line snippet) above the reply text, clickable to jump to the
target (`scrollIntoView` via `document::eval`, each line carries an `id="msg-<hex>"` anchor); replies
classify as chat for unread + mentions and can themselves be reacted to.

95. **Jump-to only works if the target is in the LOADED window.** The quoted preview scrolls to
    `#msg-<hex>` via `getElementById`; if the target message is not currently mounted (above the loaded
    history, or never synced), the JS is a no-op. There is no "load older around the target" — the feed
    loads the channel's full in-memory list, so this only bites once windowed/virtualized history lands.
96. **`‹message deleted›` covers gone AND merely-unsynced targets.** `reply_preview` resolves the
    target by id in the loaded list; a `None` (expired, auto-deleted, or a target this peer never
    received — e.g. it predates the reply via the lurker gap, items 3/12) renders the muted, non-clickable
    `‹message deleted›` form. It cannot distinguish "deleted" from "not yet here", so a reply that arrives
    before its target (reorder/catch-up) may briefly show the deleted form until the target lands; it does
    not re-render retroactively without a feed refresh.
97. **The reply body, like a mention, degrades on the over-cap blob fallback.** An over-cap reply
    (`> MAX_MESSAGE_CONTENT_BYTES`) falls back to the `message.txt` blob rail (item 7), which carries
    neither the reply context nor the structured mentions — a rare, accepted edge mirroring the mention
    fallback. Build-and-run validation only for the webview compose/render/jump (item 16); the pure
    helpers (`reply_preview` / `content_snippet` / `truncate_snippet`) and the framed encode/decode are
    unit-tested.

## Edit, delete-for-everyone, typing indicators (`core-types` / `engine` / `runner` / `harmony-app`)

Shipped (2026-12): an author edits (✎, or Up in an empty composer) or deletes (🗑, confirm inline;
Shift-click skips it) their own messages; members see "X is typing…". Edit/Delete are logged framed
`Content` (`CONTENT_KIND_EDIT`/`CONTENT_KIND_DELETE`), folded app-side (`revisions.rs`); typing is an
ephemeral skippable `KIND_TYPING` beat. See CLAUDE.md for the invariants. Limits:

113. **Deletion is best-effort erasure, not a guarantee.** Online members erase the target (and the
     author's edits of it) from their local log when the delete arrives, and late joiners hide it. But
     relay buffers keep replaying the target's CIPHERTEXT until their TTL (it folds away on arrival, and
     the engine does not re-erase a target that lands after its delete — the row stays on disk, hidden),
     an edit that arrives after its target was erased stays as an orphan row, and nothing can recall a
     copy a peer already saved, screenshotted or exported. There is no edit history ("show previous
     versions") and no moderator delete of OTHER members' messages (needs a roles/permissions model).
114. **An edit box has no autocomplete.** Editing keeps the @-mentions whose `@Name` survives in the
     new text but cannot add one (no `@`/`:` menu in the edit box), and an edit never NOTIFIES: the
     mention badge/inbox keep using the original message's mentions. An over-cap edit is refused with a
     toast (a new long message falls back to `message.txt`; an edit cannot). Build-and-run validation
     only for the webview edit box / confirm (item 16); the folds and engine paths are unit-tested.
115. **Typing beats cost one MLS generation each.** At most one per channel every
     `TYPING_BEAT_INTERVAL_MS` (4 s) while a draft is non-empty, so a long typing session adds ~15
     generations a minute to the sender's ratchet (the same cost class as presence beats; see the
     forward-ratchet note on `PresenceBeat`). Receivers time the indicator with their OWN clock and do
     not rate-limit a member who floods beats (it only refreshes one map entry). The "Show when I'm
     typing" setting turns our beats off.

## User profiles + avatars

19. **DONE** — presence is unsigned/ephemeral, not a signed record (delivered by item 17).
20. **Gossip push-on-change of records (v1 is pull-on-click).** A changed `ProfileRecord` is
    learned via the in-channel announce rail or an explicit pull; there's no out-of-channel push
    nudge ("profile changed, version N"). Bytes would still be pulled on demand.
21. **Confidential / encrypted avatars for private channels.** v1 avatars are integrity-only and
    public-by-reach. A private channel wants the bytes (and maybe the record) encrypted to the
    membership — rides the same work as items 2/12.
22. **DONE (identity v2)** — a `ProfileRecord` is signed by one of the account's DEVICES and verified
    against the account record (carried with an out-of-band pull as `ProfileAnswer`), so rotation and
    revocation need no re-signing: a record signed by a now-invalid device simply stops verifying.
23. **Abuse / rate-limiting beyond the field caps.** No rate-limiting of profile pulls or blob
    fetches, no quota on distinct cached avatars, no backpressure on `set_profile` spam. Costs only
    local resources today; revisit under adversarial load.
24. **File-transfer progress + streaming: SHIPPED (download side).** The blob rail (durable `FsStore`, `FileRef` wire type,
    GC) shipped, and BOTH the inline-render SERVE path and the native **Save…** path now STREAM via
    genuine ranged disk reads. RENDER: the `harmony-file` handler answers a `Range` request through
    `read_blob_range` (transport `export_ranges` reading ONLY the covering bao chunks, bridged by
    runner `Command::ReadBlobRange`) and caps each `206` to a 4 MiB window, so a large `<video>`
    previews/seeks WITHOUT buffering the whole file (see #38). SAVE: `save_file_to_disk` walks the
    blob in `SAVE_CHUNK_BYTES` (4 MiB) steps (`save_chunks` chunk-plan → `read_blob_range` →
    incremental `write_all` to the rfd-chosen path), so a multi-hundred-MiB save never holds the
    whole file in RAM either — a read/write failure removes the partial file instead of saving a
    truncated one. The 300 MiB-in-RAM costs (the whole-blob render-handler cache, now deleted; the
    save-side `file_bytes` buffer, now gone) are both gone. RECEIVE (shipped): `fetch_file` streams
    the blob INTO the store and returns no bytes (aborting once more than the `FileRef` size has
    arrived); the runner emits throttled `EngineEvent::FileProgress` (≤ 4/s plus the final one) and
    fails a fetch only after `FILE_FETCH_TIMEOUT` with NO progress, so a large file on a slow link is
    no longer cut off at 20 s total; the app keeps a `files_held` hash set (`has_file`, a metadata
    lookup) instead of whole bytes, shows a progress bar on the pending card, and offers Save… for
    every non-previewable file (the data-URI card is gone). An `<img>` (no `Range`) is still read
    whole, so it is capped at `MAX_UNRANGED_READ_BYTES` (32 MiB; larger images get the Save card).
    STILL missing: UPLOAD-side progress (the sender only imports locally; peers pull at their own
    pace, so there is no single upload to report), and resuming a partial download across a restart
    is whatever iroh-blobs does for a partial blob (it skips ranges already held) with no UI for it.

## Profile UI

25. **PROOF WRITTEN (migration still deferred to the next record-version bump).** The
    `ProfileRecord::signing_bytes` cross-protocol separation is now PROVEN + pinned, not just
    asserted: a rigorous argument lives on `signing_bytes` (the `# Cross-protocol domain
    separation` doc) + a `profile_signing_domain_separation` regression test. The output is
    domain-tagged at OFFSET 0 by `b"harmony-profile-record:v1"` (first byte `0x68` `'h'` > `0x3F`,
    no length prefix, no `"MLS 1.0 "`), so it is provably disjoint from MLS `SignContent`
    (openmls 0.8.1 `LABEL_PREFIX = "MLS 1.0 "` after a short TLS/QUIC length prefix) and from the
    attestation domain (`b"harmony-endpoint-attestation-v1"`, distinct + non-prefixing). The
    same shared-key reasoning the attestation crate's `ATTEST_DOMAIN` doc uses. STILL DEFERRED:
    migrating the hand-rolled prefix to a MORE explicit/structured scheme — done at the next
    `ProfileRecord` version bump (changing the signing input now would invalidate every existing
    signature = a cross-version break, exactly what the #93 compat work avoids).
26. **Presence / online indicator in the profile card.** The card shows the cached profile + a
    transient "couldn't refresh" state, but no per-member online dot. Same work as items 17/19.
27. **Replace the own-avatar re-serve shim with the durable blob store.** The runner persists OUR
    avatar bytes to `<data_dir>/avatars/<hash>` and re-serves on startup. The on-disk `FsStore`
    (feature 4) makes both own and fetched blobs durable and can retire this stopgap.
28. **Avatar cropping / zoom UI in the picker.** The runner centre-crops + downscales to 256²;
    there's no interactive crop/zoom/reposition before upload.

## Quality-of-life UI

29. **OS-level invite deep-linking (`harmony://` click-to-launch).** Invites ship as
    `harmony://join/<base64>` links; v1 is paste-to-join (fully cross-platform, no OS
    registration). Deferred: registering the scheme system-wide so clicking a link launches the
    app — needs per-OS packaging the project doesn't have yet, plus single-instance coordination.
30. **Custom CSS is unsandboxed and unversioned.** A user stylesheet (display-only, can't inject
    markup/script) targets current class names with no stability guarantee — a UI refactor may
    silently break it. Acceptable as a power-user escape hatch; revisit a theming contract if it
    becomes load-bearing.

## Message auto-deletion (feature 1)

32. **Channel-wide auto-delete (the bonus).** A creator setting one lifetime for the whole channel
    (each message living min(own, channel)) needs a propagated, founder-authored channel-policy
    record + a notion of "the channel creator", which MLS doesn't track. Per-message is v1; design
    the policy record + founder attribution together.
33. **Auto-delete wire/stored compatibility + granularity.** Stored form is migrated; wire form is
    not cross-version (a pre-feature peer can't decode the new frame — surfaces as a skipped frame).
    The expiry-INDEX half is **DONE**: the redb backend now keeps a secondary `expiry_index`
    (`expires_at_ms` BE ‖ the message's MESSAGES key → `()`) maintained on every append/remove/
    clear, so the 30s sweep does a BOUNDED range scan over `expires_at <= now` (exclusive upper
    bound `(now+1)` BE) instead of a full MESSAGES scan; a one-time, marker-gated backfill rebuilds
    the index for pre-index DBs exactly once. Only finite-lifetime messages are indexed; keep-forever
    rows never appear. The memory test fake keeps its simple scan (the index is a redb-only
    optimization; trait behavior is identical). The wire/stored-compat note above and per-message
    granularity (vs. the channel-wide policy, #32) otherwise stand.

## Message delivery during membership churn (feature 2)

34. **Sends during epoch flux are held + re-encrypted at the converged epoch — best-effort (M4).** A
    message sent while EITHER our own commit is pending OR we are BEHIND (a peer committed and we
    have not caught up — derived from the witnessed-vs-current epoch, see the M4 section) is deferred
    into `pending_sends` and flushed at the converged epoch; the composer shows a non-blocking
    "Syncing…" indicator (flip-only `EngineEvent::SyncStateChanged`) and the queued send rides the
    normal "sending…" path. This closes the COMMON staggered-propagation window, NOT a guarantee:
    - **Rapid re-rekey races.** Flushing at the witnessed epoch can still race a peer that jumps to
      E+2 while we flush at E+1; the multi-commit / partition cases (item 6) are unchanged.
    - **Unbounded-behind.** If catch-up can never complete (the only provider is offline), queued
      sends sit "sending…" indefinitely rather than failing. Acceptable for the staggered window; a
      timeout-to-failed is a possible follow-up.
    - **Trust.** `is_behind` derives from the inbound CLEARTEXT epoch (the same value BehindDetected /
      catch-up already trust), which is UNAUTHENTICATED. The engine-1 hardening (`EPOCH_BEHIND_LOOKAHEAD`,
      bounded fold + read) rejects an OUT-OF-window value (e.g. a forged `u64::MAX`) so it can no longer
      permanently poison the high-water. RESIDUAL (honest): an IN-window forged epoch — a single Live
      frame on the channel's PUBLIC group id with cleartext epoch in `(current, current+16]` — still
      passes the cheap group-id filter, takes the Behind arm without authentication, and max-folds
      `witnessed_epoch`. Since the network never reaches that fabricated epoch, catch-up can't advance
      `current`, so `is_behind` stays true and ALL sends defer into `pending_sends` (the "Syncing…" pill
      sticks) from that ONE frame until `leave_channel`/restart — and it is re-triggerable. Pure
      liveness, no integrity/confidentiality impact (a real send is still locally logged + resendable);
      same de-scoped class as rate-limited catch-up-spam / suppression, out of the current threat model.
      Possible fix (a later release): clear/decay `witnessed_epoch` when a catch-up cycle makes no
      forward progress, or cap the defer duration with a timeout-to-failed.
    Still not covered (no per-message acks — item 4): a foreign concurrent commit can still race a
    third party's best-effort gossip send; manual resend is the recovery path.
35. **DONE (leave notices).** Leaving broadcasts a logged `Content::Leave`; the members show a
    "left the channel" line, the author's other devices leave too, and the designated member (the
    same one that removes revoked devices) commits the removal of every leaf of the account. See
    CLAUDE.md "Leaving notifies". Residual limits: (a) best-effort delivery: if no member receives
    the `Leave` (nobody online, and the leaver's own relay buffer is purged), the ghost leaf stays
    until someone removes it by hand; (b) the removal waits for the designated member to be online
    (the same liveness gap as revocation); (c) a `Leave` sent while our own commit was pending or we
    were behind is encrypted at our current epoch and may not decrypt for members already past it;
    (d) there is no "joined the channel" line yet.

## File / image / video attachments (feature 4)

36. **DONE** — protect-callback blob GC (keep-set = engine-referenced hashes; reclaims expired /
    left-channel / orphan bytes within ~one GC cycle). (See ARCHITECTURE.md.)
37. **DONE (files) — provider rotation (docs/sync-model.md, rule R1).** The download reconciler
    (`runner/src/loop_state/file_wants.rs`) tries the relay file buffer, then each learned peer of
    every space that references the file or that its authors are in, in turn, with backoff, so a
    file whose author is offline comes from any member who holds it (fetched blobs ARE re-served:
    iroh-blobs serves every blob in the store). Avatars still use `resolve_provider(author)` once.
38. **DONE** — inline image/video render via the `harmony-file` custom asset protocol (app side,
    `crates/app/src/file_asset.rs`): the `<img>`/`<video>` `src` is
    `/harmony-file/<b64-mime>/<size>/<hex>` and the handler streams the blob bytes by hash from the
    local store with HTTP `Range` support (200/206), removing both the per-render base64 `data:` clone
    AND the 16 MiB inline cap for image/video, and letting large video stream/seek. Non-previewable
    types keep the gated data-URI download card; avatars now render from the same path by hash. The handler now
    does a TRUE ranged DISK read (#24): a `Range` request reads only its span via `read_blob_range`
    (no whole-blob handler cache — the old bounded ~64 MiB whole-file cache was removed), and each
    `206` is capped to a 4 MiB streaming window so an open-ended `bytes=0-` from a media element never
    pulls the whole file into one response. The `size` segment (the `FileRef` byte length) rides the
    URL so the handler resolves the `Range`/`Content-Range` total without reading the blob first; a
    no-`Range` request (an `<img>`) still reads whole (images are small). The runner-handle wiring,
    image preview, and large-video stream/seek are human build-and-run verified (DEFERRED.md #16,
    webview runtime). Mirrors the `harmony-screen` protocol. URL is a path (not a `harmony-file://`
    scheme) because dioxus 0.7's `use_asset_handler` routes by first path segment on the `dioxus://`
    origin, not a per-name wry scheme.

## Voice/video calls — media plane

39. **DONE** — real SFrame (RFC 9605) AEAD over RustCrypto, all five suites, validated against the
    Appendix C vectors. (`harmony-media-sframe`; see ARCHITECTURE.md.)
40. **SUPERSEDED for media** — the carrier uses per-frame QUIC uni-streams (the MoQ pattern, whole
    frame per stream ⇒ no fragmentation), not RFC 9221 datagrams. (Item 62 is the optional
    voice→datagram hybrid.)
41. **No per-frame epoch/key-generation marker on the wire.** `protect`/`unprotect` key off the
    engine's CURRENT epoch (the header carries none), so a host must advance every participant's
    epoch in lockstep and a mid-rekey straggler fails `unprotect` and drops (graceful loss). An
    on-wire epoch marker (item 53) is what would let mixed-epoch frames decode during a rekey.
42. **Call setup / teardown / negotiation rides the message plane — partially.** A minimal call
    concept shipped (start/end/`send_media`, a shared default track layout). Still unbuilt: negotiated
    per-sender track descriptions (the track-kind namespace is call-global) and a ring/join/leave flow
    on the `AppPayload` rail.
43. **DONE** — Opus codec + mic capture + playback in the impure shell (voice). (`harmony-media-io` +
    `harmony-media-cpal`; screen is item 67.)
44. **Quality + resilience: congestion control, DSP, NACK, adaptive jitter.** No bandwidth estimation
    / congestion control; no AEC/AGC/noise-suppression (item 69); no NACK retransmit; the jitter
    buffer is fixed-delay (item 72). `frame_seq` is `u32` and wraps without special handling
    (multi-day continuous stream only).

## Media keying + hardening (`harmony-media-sframe` / `harmony-media-keys`)

45. **DONE** — MLS-exporter `base_key` population + the §5.2 KID structure, cached per epoch.
    (`harmony-media-keys`; see ARCHITECTURE.md.)
46. **Per-track KID + per-track cipher suite (bandwidth optimization).** The protector fixes ONE
    suite per call; RFC §4.5 allows a cheaper suite per stream (CTR-HMAC-64 for voice, GCM-128 for
    screen). Needs the negotiated track descriptions (item 42).
47. **DONE** — Anti-replay window (RFC §7.4, §9.3). The SFrame receive path now runs a per-`(epoch,
    kid)` sliding anti-replay window of width 64 (`media-sframe`'s pure `ReplayWindow`, the standard
    IPsec/DTLS window: a `max_ctr` high-water + a 64-bit seen-mask), so a captured `(KID, CTR)`
    ciphertext re-injected by a relay is rejected (`SframeError::Replay` → `ProtectError::Replay`,
    dropped like any other `unprotect` failure with a soft `EngineEvent::Warning`). The check is run
    ONLY AFTER the AEAD authenticates the frame, so a forged/high-CTR frame can never advance or
    poison the window (a DoS on legit lower-CTR frames). Per-KID binds to per-sender via the §7.2
    engine binding; a new epoch's KID is a fresh window. The receive window is kept SEPARATE from the
    send-side nonce-reserve counter (item 51). Defense-in-depth — replay was (and remains) a liveness
    concern out of the current threat model; this just makes re-injection cheap to reject.
48. **The §5.1 sender-keys / hash-ratchet keying scheme is NOT used.** The project chose the
    MLS-exporter path (item 45); the ratchet alternative is deliberately unbuilt. Revisit only if a
    non-MLS media-keying mode is ever wanted.
49. **DONE** — the §5.2 epoch low-order-bit width `E` is a chosen app constant (`call_epoch_bits`,
    default 8 ⇒ a 256-epoch reorder window).
50. **Verify zeroization coverage.** Derived keys and `base_key` are `Zeroizing`, but intermediate
    `Vec`s inside the RustCrypto primitives (HKDF PRK, AES/HMAC key schedules, GCM state) aren't under
    our control. A real key-hygiene pass is deferred (keys are ephemeral per-epoch).
51. **DONE** — ACTIVE nonce-safety. The DEFAULT is now DURABLE COUNTER RESERVE-AHEAD
    (`media-nonce-persist`): the runner persists the SFrame send counter per `(channel, epoch, kid)`
    (a `MediaCounterStore` redb table) and on restart RESUMES it past every used value, so the first
    call after launch starts INSTANTLY with no epoch advance and CTR=0 never recurs under the
    unchanged `base_key`. Reserve-before-use: a block (`RESERVE_BLOCK` = 1024) is durably written
    BEFORE any counter in it is emitted; a clean shutdown rewrites the EXACT current counter, so only
    a CRASH wastes counters — bounded by `RESERVE_BLOCK` (≤ 1024 `u64` counters, negligible). The
    forced one-MLS-epoch-advance (`ensure_media_ready`) is kept ONLY as the FALLBACK when the
    reservation is unrestorable (a legacy DB, or no media sent at the revived epoch). (See
    ARCHITECTURE.md / CLAUDE.md; the active half of NONCE-SAFETY.)
52. **DONE** — engine-owned `SframeProtector` with the new-epoch `base_key` pushed in on every epoch
    advance. (`engine-call-keys`; see ARCHITECTURE.md.)
53. **On-wire epoch / key-generation marker (mixed-epoch decode during a rekey).** The provider looks
    up `base_key` by the full epoch and deliberately won't resolve an epoch from a KID's low-`E` bits
    (a rollover collision could return a wrong-epoch key). Decoding a frame produced at epoch E while
    the receiver is at E+1 needs a per-frame epoch/generation marker (the header carries none — item
    41). Until then a mid-rekey straggler drops.
54. **Per-track KID `context` allocation.** The §5.2 KID `context` is always 0 (one logical stream per
    sender); a distinct `context` per track (so voice and screen get distinct keys) needs the
    negotiated track descriptions (items 42/46). (Recomputing KIDs on epoch advance is done.)

## Frame milestone / carrier

55. **DONE** — the runner dispatches `EngineStep.media` over the attested per-frame-stream carrier and
    feeds inbound frames back with the authenticated sender. (`runner-media-assembly`.)
56. **DONE** — `media-core`'s `MediaEngine` integrated into the engine, fed by the call keys; frames
    move as opaque bytes with a superseded-epoch staleness guard. (`engine-media-lane`.)
57. **Capture / codec / playback shell — VOICE and SCREEN (M1) are live end to end.** Real
    SFrame-encrypted frames move engine → attested QUIC stream → engine → event; voice is
    decoded/played via real cpal devices, screen is rendered via `<video>`/MSE (item 67). Stays
    OPEN for the screen-share follow-ups (items 80-84) and the call-quality/scale follow-ups
    (items 68/69/72/73).
58. **DONE** — ACTIVE nonce-safety wired to PROCESS RESTART (not transient reconnect): durable
    counter reserve-ahead by default, the forced epoch advance as the fallback. (Same as item 51.)
59. **DONE** — LIVE attestation wiring: the carrier runs the handshake before any frame and tags each
    inbound frame with the authenticated sender; the engine's §7.2 binding drops a non-roster sender.
    (`transport-media-carrier` + `runner-media-assembly`.)

## Attestation follow-ups

60. **Per-connection validity / re-attestation on rotation.** The binding is valid for the connection's
    life only; an endpoint-key rotation (reconnect on a new transport key) requires a fresh handshake.
    `VerifiedBindings::record` permits the rebind; the runner must actually re-run the handshake and
    `forget_endpoint` the dead one (pairs with item 66).
61. **Attestation message versioning / negotiation.** `ATTEST_DOMAIN` carries a `v1` token but there's
    no version negotiation. Bump the domain token + add negotiation when the construction next changes.

## Transport media carrier follow-ups

62. **Voice → QUIC-datagram hybrid.** Every frame rides its own uni-stream (great for screen
    keyframes). Small, frequent voice packets could instead ride RFC 9221 datagrams (lower per-frame
    overhead), keeping streams for screen. A later tuning.
63. **Seq/track-aware stale-stream reset.** The bounded-in-flight FIFO resets the OLDEST stream blindly;
    a smarter policy would reset a SUPERSEDED frame's stream — but the transport can't parse ciphertext,
    so it needs an opaque staleness/seq hint passed on `send_media_frame`.
64. **Collapse to ONE bidirectional connection per pair.** Today A↔B media uses two connections (one per
    direction). Collapsing needs simultaneous-dial dedup (pick one deterministically) + re-attestation
    only once.
65. **Congestion control beyond crude in-flight bounding. PARTLY DONE (protocol v27).** The screen
    share now adapts its bitrate to its watchers' links (loss and queueing delay from the QUIC
    connection's counters plus our queued sends; see #84) and pauses a backed-up watcher until a
    keyframe. Still open: a real bandwidth ESTIMATE (the controller steps a fixed ladder on
    congested/clear rather than tracking a rate), pacing, stream PRIORITY so voice is never queued
    behind a screen frame on a busy link (quinn supports `SendStream::set_priority`), and adapting
    voice (Opus bitrate/FEC).
66. **Re-attestation on reconnect (the runner's job, pairs with item 60).** An `internet`-mode
    endpoint-key rotation needs `connect_media` re-run + `disconnect_media` of the dead one. The carrier
    supports it; the runner must drive it on reconnect.

## Live audio follow-ups (`harmony-media-cpal`)

67. **DONE (M1, macOS)** — screen share: macOS ScreenCaptureKit capture → ALL-INTRA H.264 (openh264,
    vendored) → hand-rolled fragmented-MP4 muxer (one self-contained `ftyp+moov+moof+mdat` segment per
    frame) → shipped on the existing `CALL_SCREEN_TRACK` → rendered on the receiver via a native
    `<video>` + Media Source Extensions (the webview decodes H.264; nothing in Rust). New `harmony-screen`
    crate + runner `ScreenBackend`/`spawn_with_screen` + a `SCREEN_SHARE_FPS` capture loop + a runner-emitted
    `EngineEvent::ScreenFrame` + an app custom-protocol/JS-MediaSource render path. ALL-INTRA keeps
    media-core's "latest complete frame" policy correct with NO media-core change. (See ARCHITECTURE.md /
    CLAUDE.md.) What remains is items 80-84.
68. **DONE (voice).** N-party PCM mixer for group voice: `media-io::mix` (a pure saturating i32→i16
    sum) + a runner per-sender PCM staging FIFO and a fixed ~20 ms mix pump (`on_mix_tick`) combine
    3+ remote speakers into ONE playout frame, instead of playing each decoder straight to the sink
    (which interleave-garbled them). Capture/send was already N-ready (one mic fans out to the
    roster). v1 is the saturating sum only; per-speaker GAIN + perceptual limiting / AGC (item 78)
    and active-speaker detection / per-speaker UI (item 79) are the deferred refinements.
    Screen/video mixing stays out (item 67).
69. **DONE — AEC / AGC / noise suppression.** `media-io::VoiceProcessor` wraps `sonora` (a pure-Rust
    port of the WebRTC audio-processing module: AEC3 echo canceller, noise suppressor, AGC2 adaptive
    digital gain + a fixed +6 dB boost + limiter, high-pass filter; BSD-3, no C++ build). The boost
    (2026-12-29, "voice is really quiet") lifts speech from WebRTC's default ~-22 dBFS RMS to ~-17;
    it also lifts steady background noise by 6 dB, which the noise suppressor keeps low. The runner gives each call (and the
    self-test) one processor: the mix pump feeds it every frame the speaker plays (silence when nobody
    talks) as the echo reference, and every captured frame is cleaned BEFORE the self-VAD and the Opus
    encode. Processing runs in 10 ms blocks (two per 20 ms frame); AEC3 estimates the acoustic delay
    itself. Settings → Audio: Echo cancellation (on), Noise suppression Off/Low/Moderate/High/Very high
    (Moderate), Automatic gain (on), applied LIVE via `RunnerHandle::set_voice_processing`. Local
    capture-side only: no wire change. Tests: echo removal / near-end survival / noise reduction unit
    tests, plus a runner end-to-end test where B's speaker leaks into its mic and A's echo collapses
    (~60 dB) when B turns AEC on. **Still deferred:** feeding the device's real output/input latency as
    the AEC delay hint (AEC3 converges without it in tests; a hint would speed convergence on devices
    with large buffers), and a "voice activity" mic threshold / push-to-talk.
70. **DONE** — device-selection UI: `media-cpal` enumerates input/output devices, the backend opens a
    selected device (else default) read at each call start, and Settings → Audio persists the choice.
    (`media-live-robustness`; mid-call hot-swap is item 73.)
71. **DONE** — non-48 kHz resampling between the device's native rate and the codec's 48 kHz via
    `rubato` (a 48 kHz device is an exact passthrough). Fixed-ratio — clock-drift is item 72.
    (`media-live-robustness`.)
72. **Adaptive jitter buffer / clock-drift handling.**
    - **(a) DONE — adaptive jitter TARGET (`media-core`, deterministic).** The voice jitter buffer's
      hold is no longer fixed. Per `(sender, voice track)` the receiver keeps an RFC 3550 §6.4.1
      smoothed interarrival jitter estimate `J` (`receive.rs`: `VoiceReceiver::observe_arrival`,
      `J += (D - J)/16`, where `D` is the deviation of the actual interarrival gap from the gap
      expected at the nominal `VOICE_FRAME_MS=20` cadence). The EFFECTIVE playout target is
      `effective_target_ms = clamp(base + K·J, base, base + cap)` with `base = voice_target_delay_ms`
      (now the FLOOR), `K = JITTER_TARGET_K = 3`, and `cap = voice_max_adaptive_delay_ms` (new
      `MediaConfig` field; production `MEDIA_VOICE_MAX_ADAPTIVE_DELAY_MS = 200`, so the effective hold
      ranges `[80, 280]` ms; `cap = 0` disables adaptation = the old fixed behavior). The `/16` EWMA is
      the anti-oscillation damping — the target drifts smoothly up under jitter and decays back to the
      floor when calm. Fully sans-io (time is the caller's `now_ms`), so it is deterministically
      unit-tested (`receive.rs` `jitter_tests` + `tests.rs::adaptive_jitter_target_reduces_late_drops`):
      calm→target stays at base, bursty→widens, subsides→narrows monotonically, clamped, per-sender
      independent, and fewer `late_dropped` than the fixed buffer on an identical reordered schedule.
    - **(b) STILL DEFERRED — clock-drift / ring-fill resampling (needs live audio).** Two machines'
      audio clocks drift, so over a long call the `media-cpal` playback ring slowly under/overruns
      (silence/drop). The resampler (item 71) is fixed-ratio (it makes the device meet 48 kHz; it
      doesn't track ring fill). A proper fix tracks fill level and resamples to hold latency. This
      lives in the IMPURE device layer (`media-cpal`) and cannot be CI-verified — it needs a live call
      to validate. Crude overflow=drop / underrun=silence is the current floor.
73. **Mid-call device hot-swap + cross-OS.** (a) A device SELECTION change applies only on the NEXT call
    start (an in-call switch needs tearing down + rebuilding the live source/sink; a device that
    DISAPPEARS mid-call IS recovered, but a deliberate picker change is not). (b) The device path is
    only validated on macOS — Linux/Windows want their own bring-up.
74. **Channel call-presence is approximate** (the unread half is DONE — see below). Active-call state +
    participant count are folded app-side from propagated `Content::Call` Join/Leave signals — accurate
    for the normal path but approximate (a peer that crashes without a Leave lingers, mitigated by
    evicting on `PresenceChanged{online:false}`). An authoritative count needs media-plane presence.
    Only the call-opening/closing feed lines surface (interior join/leave are silent). These remain
    deferred.
    - **DONE — persisted per-channel unread.** The rail's UNREAD badge is now durable: a per-channel
      last-read Lamport LOGICAL clock is persisted in `Settings.last_read` (app-only, no protocol
      surface) and the badge is recomputed from it on startup via `helpers::unread_after`, so unread
      survives a restart. The marker is advanced (a watermark, forward-only) when a channel is viewed —
      opened, or a message arrives while it is selected. Receiver-side, in-session increment for a
      non-selected channel is unchanged.

## Cross-OS / platform bring-up (`cross-os` milestone)

75. **Linux real-device audio is UNTESTED (the headline cross-OS gap).** CI now builds and
    unit-tests the whole workspace — including `media-cpal`→ALSA — on `ubuntu-latest`, but no one has
    driven a LIVE call on Linux (no test machine available). The code path is OS-agnostic and should
    work (cpal→ALSA, native-rate open + `rubato` resample, the device-change rebuild loop), but that
    is reasoning, not evidence. Do NOT claim Linux audio works. Bring-up = run the Part D manual
    checklist (CLAUDE.md) on a real Linux box: capture/playback both ways, device picker, mid-call
    device-change recovery, and macOS↔Linux interop over `HARMONY_NET=internet`. Supersedes the
    Linux half of item 73(b).
76. **ALSA device-enumeration noise (Linux picker clutter).** `input_devices()` / `output_devices()`
    (`media-cpal/src/device.rs`) return MANY virtual ALSA entries on Linux — `default`, `sysdefault`,
    `pulse`, `pipewire`, `hw:N,M`, … — so the Settings → Audio picker will be cluttered and
    confusing. Deferred deliberately: deduping exact-duplicate NAMES is safe, but hard-filtering by
    guesswork (e.g. dropping `hw:*` or keeping only `default`) is NOT, because Linux audio is
    untested here (item 75) and the "right" entry varies by sound server. Revisit with item 75's
    real-device bring-up so any filter can be validated against actual playback.
77. **Windows runtime audio is CI-BUILT but not yet human-tested.** The matrix proves Windows
    COMPILES + unit-tests green (cpal→WASAPI, vendored libopus), but real capture/playback rests on
    the Part D manual checklist (CLAUDE.md), which a human must run: the mic-privacy gate ("Let
    desktop apps access your microphone"), the WASAPI device picker + mid-call device-change
    recovery, and the macOS↔Windows interop call. No Windows-specific runtime bug is recorded here
    yet ONLY because no human run has happened — record any found against this item. Supersedes the
    Windows half of item 73(b).

## Group-voice mixer follow-ups (`media-io` / `harmony-runner`)

78. **Perceptual limiting / AGC on the mix (clip avoidance) — STILL DEFERRED.** Per-speaker GAIN
    now ships (call-ui milestone): the mixer is `media-io::mix_gained`, each remote speaker scaled
    by a runner-owned per-user volume before the saturating i32→i16 sum (manual per-person balance,
    `RunnerHandle::set_volume`). What remains deferred is the AUTOMATIC stage — a perceptual limiter
    / normalization / AGC ahead of the clamp so several simultaneously LOUD speakers stay off the
    rails without the user hand-balancing. The flat saturating sum (at unity, or whatever gain the
    user set) is still the floor, and per-user volume covers the manual case. Ties into the AEC/AGC
    DSP work (item 69).
79. **DONE (speaking indicator + per-speaker volume).** Active-speaker detection ships: the runner's
    mix pump (`on_mix_tick`) taps each remote sender's PRE-gain decoded energy, runs a pure debounced
    VAD (`speaking_next`, ~500 RMS threshold + ~250 ms silent-hold), and emits
    `EngineEvent::SpeakingChanged { channel, identity, speaking }` on a FLIP only. The GUI surfaces it
    as a speaking ring on a reusable `Participant` tile in a `CallView`, alongside a per-user volume
    slider (item 78's gain). Still deferred: speaker-ORDERED tiles (auto-reordering by who's talking),
    and feeding the same "speaking" signal into a video-tile highlight when the video milestone lands.

## Screen-share follow-ups (`harmony-screen` / `harmony-runner` / `harmony-app`) — M1 shipped (item 67)

80. **M2 `screen-deltas`: inter-frame compression + in-order delivery. SHIPPED (periodic-IDR variant).**
    M1 was ALL-INTRA (every frame an independent keyframe) — simple and loss-robust, but bandwidth-heavy.
    M2 switched screen to INTER-FRAME (P-frame) coding, which needed THREE things together, all now
    done: (a) the encoder emits a GOP with deltas — `harmony-screen`'s `H264Encoder` sets a PERIODIC IDR
    every `2 * fps` frames (`EncodeConfig::idr_interval`) with P-frames between, dropping the per-frame
    `force_intra_frame`; `EncodedFrame.keyframe` reports the encoder's REAL per-frame IDR flag. The muxer
    (`Fmp4Muxer::segment(annexb, keyframe)`) now attaches the init (`ftyp+moov`) ONLY to a keyframe
    segment (`ftyp+moov+moof+mdat`); a P-frame is a `moof+mdat` fragment, with monotonic `seq`/
    `baseMediaDecodeTime` and per-frame sync-sample flags. The pipeline surfaces `EncodedSegment {
    keyframe, bytes }`, and the runner ships the real `keyframe` bit on `send_media`. (b) media-core
    gained an IN-ORDER screen delivery mode (`ScreenReceiver`): completed frames release in ascending
    `frame_seq`; a gap whose deadline passes DROPS forward to the next buffered keyframe (or resets to
    UNSYNCED and waits) — a P-frame is undecodable without its predecessors — surfacing a `MediaLoss`.
    This replaced the M1 "latest complete frame" policy. (c) RECOVERY is the PERIODIC IDR (≤ ~2 s),
    chosen INSTEAD of a keyframe-on-loss/-join feedback channel: a receiver that lost a reference or
    joined mid-GOP simply re-syncs at the next IDR. The MSE manager (`app/src/screen.rs`) detects a
    keyframe STRUCTURALLY (init prefix), appending the init once and the media thereafter. **Then
    SHIPPED (milestone `screen-hwencode`, M2 hardware/perf):** macOS VideoToolbox HARDWARE H.264 behind a
    new `H264Encode` trait (`harmony-screen`'s `encode_vt::VideoToolboxEncoder`) with the software
    openh264 `H264Encoder` as the fallback (`ScreenEncoder::new` selects HW-if-available-else-software);
    the capture+encode moved OFF the runner loop onto a per-share WORKER THREAD (`run_screen_worker`,
    sending segments over a bounded channel into `on_screen_segment` — the loop's only screen work is the
    engine-touching gate+send); and the default raised to 1080p / 30 fps / ~4.5 Mbps. The
    wire/keying/carrier/track/MSE path is UNCHANGED — still opaque fMP4 segments + `send_media(..,
    keyframe)`; only the encoder backend, the threading, and the res/fps default changed. **Still
    deferred / NEXT:** 1080p/60; Windows/Linux hardware encode (Media Foundation / VAAPI behind the same
    `H264Encode` trait — see item 81 for the matching capture side); adaptive bitrate/congestion control
    (item 84); a keyframe-on-request feedback channel (faster than ≤ ~2 s recovery) stays deferred.
    Per-track cipher suite (item 46) and per-track KID context (item 54) pair naturally with the later
    video work.
81. **Cross-OS screen capture — Windows WGC SHIPPED; Linux PipeWire still deferred.** Capture now runs on
    macOS (ScreenCaptureKit) AND Windows (Windows.Graphics.Capture / WGC, `crates/screen/src/capture_win.rs`,
    behind the same `ScreenCapture` trait); the codec (openh264) + muxer + the `<video>`/MSE render were
    already cross-platform. A Windows peer can ORIGINATE a share of the ENTIRE primary display (the Share
    control now shows on Windows too); the SOFTWARE openh264 encoder is reused (no HW encode yet). WGC has no
    capture-permission prompt (unlike macOS TCC), so there is no gate. Implementation notes: a dedicated
    capture thread owns the WinRT apartment + message pump and a free-threaded `Direct3D11CaptureFramePool`;
    each frame is copied GPU→CPU-readable STAGING texture, `Map`ped, row-pitch-dropped into a tight BGRA
    buffer, CPU-downscaled (nearest-neighbour) to the capped target dims, and landed latest-wins in a shared
    slot the runner polls via `next_frame`. The yellow capture border is disabled best-effort
    (`SetIsBorderRequired(false)`, no-op on older Windows). The `windows` crate (already in-tree via the
    Dioxus/wry + cpal stack) is pinned `=0.62.2` so the WGC features only UNION onto the existing node — no
    cargo-deny/source change. Like audio, the live WGC path can't be CI-verified — see the Windows
    screen-share Part D checklist in CLAUDE.md. **SHIPPED since (#86a):** any monitor or one window
    (`CreateForMonitor` / `CreateForWindow`), picked in the share picker. **Still deferred / NEXT:** Windows HARDWARE encode (Media
    Foundation — items 80/84); a higher-quality / faster downscale (the v1 CPU nearest-neighbour resize is a
    follow-up perf item); the WGC border toggle if a target build lacks it; and the Linux backend (PipeWire
    portal — its own permission + device story, also not CI-verifiable).
82. **Webcam / camera video.** Only the SCREEN track carries video in M1. A camera track wants its own
    capture seam (a `CameraCapture` alongside `ScreenCapture`), a track-kind, negotiated track
    descriptions (item 42), and likely inter-frame coding (item 80) since camera content compresses
    poorly all-intra. The `Participant` media slot + `<video>`/MSE render path already generalize.
83. **Multi-sharer compositing / layout.** M1 renders each sharer's `<video>` in its own participant
    tile (the grid already supports N tiles). A "focus the active share" / picture-in-picture / spotlight
    layout, and any compositing of multiple simultaneous shares, is deferred — as is a polished
    full-screen / pop-out viewer.
84. **PARTLY DONE (protocol v27): watcher-only sending + adaptive bitrate.** A share is sent only to
    the members who watch it (`Signal::Watching`, auto-watch by default, Watch / Stop watching per
    share), voice only to members of our voice room, and the encoder's bitrate follows a 5-step
    ladder (100/70/50/35/25 % of full, floor 400 kbps) driven by per-watcher congestion, with a
    keyframe forced for each new watcher (CLAUDE.md "A screen share goes ONLY to its WATCHERS").
    STILL OPEN: changing RESOLUTION or FPS with the rate (the viewer's MSE player appends one init
    segment, so a size change needs the JS to re-init the SourceBuffer), SIMULCAST (one encode at a
    time means the slowest majority sets everyone's quality), and relaying a share through other
    viewers for large audiences (streamer-assigned tree, two hops at most; needs a per-stream
    signature since SFrame keys are shared by the whole call, RFC 9605 §9.4). Original note: the screen encoder is a
    FIXED bitrate/fps/resolution cap (`EncodeConfig`, now 1080p @ 30 fps @ ~4.5 Mbps after milestone
    `screen-hwencode`) chosen to keep an inter-frame fragment under the ~1 MB/frame carrier cap; there is
    no bandwidth estimation, no adaptive bitrate, no pacing, and no backpressure beyond the carrier's
    crude in-flight stream bound (a complex 1080p IDR that exceeds the cap is dropped and recovers at the
    next periodic IDR). A real deployment wants the encoder to track available bandwidth and adapt
    resolution/fps/quality — and VideoToolbox exposes `DataRateLimits` / dynamic `AverageBitRate` to do it
    cheaply on the macOS HW path.
85. **Screen-share start/stop signal SHIPPED; off-thread encode SHIPPED.**
    (a) **SHIPPED:** an explicit "started/stopped sharing" beat (`ScreenShareBeat`, skippable kind
    `KIND_SCREEN_SHARE`=6, ephemeral like presence/status) is sent once per transition, and a viewer drops
    the tile the moment the sharer stops, ignoring straggler frames for a 1 s grace. The ~2 s idle timeout
    remains as the fallback when the beat is lost. STILL DEFERRED: the tile still APPEARS on the first
    frame (the UI does not yet label "X is sharing" before video arrives). (Since protocol v13 the share
    state rides every `MemberState` heartbeat, so a late joiner learns it within one presence interval and
    a lost transition beat is corrected by the next heartbeat.) (b) **SHIPPED (milestone `screen-hwencode`):** the H.264 encode no
    longer runs inline on the runner loop — each share owns a dedicated worker thread
    (`run_screen_worker`) that captures+encodes and ships finished segments over a bounded channel into
    `on_screen_segment`; the worker is signalled to stop (an `AtomicBool`) + detached on
    stop/end-call/leave, and a per-share `generation` stamp drops any late segment from a replaced
    worker. So a heavy 1080p encode can no longer jank the 20 ms voice cadence. (c) No SYSTEM-AUDIO
    capture accompanies the screen (scap-style audio was deliberately avoided for the cpal link
    conflict); a shared tab's audio would need its own path — see item 86.
86. **Screen-share enhancements: shipped + still-deferred bits.** SHIPPED (M1.5, all macOS / local):
    a self-PREVIEW (the runner emits a local `ScreenFrame` for our own segments so the sharer sees what
    they share) + a self mic SPEAKING ring (`self_vad` over our captured PCM, separate from the remote
    VAD — feedback the mic is live); and watcher EXPAND/THEATER (`focused_share` app-state; CSS enlarges
    the focused tile + hides the rest) plus double-click OS FULLSCREEN (JS `requestFullscreen`). STILL
    DEFERRED: **(a) DONE — the share picker.** A Discord-style modal (`crates/app/src/share_picker.rs`)
    lists Screens then Windows with thumbnails (macOS: ScreenCaptureKit list + SCScreenshotManager, 14+;
    Windows: EnumDisplayMonitors / EnumWindows filtered to visible, uncloaked, unowned, titled windows
    of other processes + GDI PrintWindow/BitBlt), on both capturing OSes. It starts the share with
    `spawn_forever` (the scope footgun that sank the first attempt). A shared window that closes ends
    the share by itself (`ScreenCapture::ended` → `EngineEvent::ScreenShareEnded`). The system
    `SCContentSharingPicker` was not used: it is macOS-only and Windows needs the same picker anyway.
    **(b)** desktop / system
    audio — ScreenCaptureKit can capture it (`with_captures_audio`), but ROUTING it into the call needs
    a real cross-cutting change (mix system audio into the outgoing Opus, or a second audio track that is
    SFrame-keyed + decoded + mixed on the far side); **(c)** a separate-OS-window POP-OUT of the share (a
    second `dioxus-desktop`/wry webview window — non-trivial; in-app expand + true fullscreen cover the
    core need); **(d) DONE** — MULTI-DISPLAY selection (each display is its own picker entry,
    `ShareSourceId::Display`); **(e)** WINDOW-RESIZE mid-share: the picture now FOLLOWS a resize, scaled
    into the encoder size fixed at share start (Windows recreates the frame pool at the new size;
    ScreenCaptureKit scales a window filter itself), so a much larger or differently shaped window is
    stretched to that size rather than re-fit. A true re-fit (re-initialising the encoder + MSE at the
    new aspect) is deferred.

## Cross-version compatibility & in-app updates

93. **Cross-version wire compatibility (mixed-version peers) — Compat-M1 + M2 + M3 DONE; the receiver-skip +
    warn ladder is COMPLETE.** **Superseded 2026-12-04 (core-architecture PR B, protocol v10):** the V1
    flat form, the V2 dual chat path (`KIND_CHAT` + `KIND_CHAT_EXT`) and the frozen `Content` index
    rule are gone. One frame version (3) carries every logged message as a `(content_kind,
    content_body)` pair with receiver-derived id/author/channel; unknown kinds still skip and unknown
    content kinds still become the placeholder. CLAUDE.md describes the current rules; the history
    below is kept for context. The project is built as "everyone updates together" (`Cargo.lock` committed,
    no version negotiation), so two DIFFERENT app versions in one channel did NOT gracefully interoperate.

    **DONE (Compat-M1, 2026-06-19) — the `AppPayload` envelope layer.** The app-frame plaintext is now a
    versioned, kind-tagged, length-delimited envelope: `[APP_PAYLOAD_V2] ‖ postcard(AppEnvelope{ kind:
    u32, body: Vec<u8> })`, where `body` is the postcard of the inner type for a kind in an APPEND-ONLY
    wire-kind registry (`KIND_CHAT`/`KIND_PROFILE`/`KIND_PRESENCE`). An OLDER peer that meets a TOP-LEVEL
    kind it doesn't know now SKIPS the frame gracefully (`decode_payload` → `Ok(None)`; `process_live`
    emits one `Warning` and the receive ratchet still advances) instead of hard-erroring and dropping it.
    A V2 peer still reads the legacy flat `[APP_PAYLOAD_V1] ‖ postcard(AppPayload)` form (read-old
    courtesy); we EMIT only V2. The leading version byte stays the HARD boundary (an unparseable future
    byte is still a typed drop); KINDS are the soft, skippable evolution axis within V2. New wire info now
    rides a NEW kind, NEVER a positional field on an existing wire struct. `MessageId` is UNCHANGED (still
    blake3 over `postcard(Content)` — the envelope is a transport concern, the id a content concern).
    Engine-only (`crates/engine/src/engine.rs`); `core-types`/`store`/`relay`/`runner`/`app` untouched.

    **DONE (Compat-M2, 2026-06-19) — the framed-content placeholder (the DUAL-PATH).** A FUTURE top-level
    `Content` variant now degrades to a VISIBLE "unsupported message" placeholder on an older peer instead
    of vanishing. SETTLED design = DUAL-PATH (chosen because reframing ALL chat would break Tier-0 text
    interop with M1 peers): the CURRENT content set (`Text`/`File`/`Call`/`Mention`/`Reaction`) keeps
    riding the LEGACY `KIND_CHAT`=0 body = `postcard(Message)` UNCHANGED (zero M1↔M2 regression). A future
    variant instead rides a NEW framed kind `KIND_CHAT_EXT`=3 whose body is a length-delimited
    `WireMessage { id, channel, author, time, lifetime_ms, content_kind: u32, content_body: Vec<u8> }`. An
    older peer SKIPS kind 3 (M1's existing skip); an M2+ peer that doesn't know `content_kind` rebuilds the
    message with `content = Content::Unknown { kind, raw }` (frozen index 5) and renders the placeholder.
    KEY SIMPLIFIER: `Message.id` rides the wire HEADER and the receive path NEVER recomputes it, so an
    unknown-content message keeps its real id/author/time/lifetime — **no `MessageId` change, no id-scheme
    bump**, and author==MLS-sender binding still holds. `Content::Unknown` is LOCAL/DECODE-ONLY:
    `encode_payload` refuses to wire-send it (`EngineError::UnsendableContent`); it is storable so the
    placeholder persists in causal order. The append-only FRAMED-content registry
    (`decode_framed_content`) is EMPTY in M2 — the machinery ships before any variant uses it (as M1
    shipped its envelope first); a future variant adds its `content_kind` arm there + routes its send
    through the framed path. Engine-only codec (`crates/engine/src/engine.rs`) + the new `Content::Unknown`
    in `core-types` + the app's muted `.msg-unsupported` line; `relay`/`store` untouched (they forward
    opaque ciphertext / log typed `Message`s).

    **NESTED-ENUM BOUNDARY (honest limit of M2).** Framing is at the TOP-LEVEL `Content` variant ONLY. A
    future NESTED variant added inside an EXISTING legacy variant — e.g. `EmojiRef::Custom` inside
    `Content::Reaction` — makes `postcard(Message)` fail all-or-nothing on an older peer (the legacy
    `KIND_CHAT` body can't length-delimit content), so THAT message DROPS (not a placeholder). To add such
    a feature gracefully you must: introduce it as a NEW TOP-LEVEL `Content` variant on the framed path;
    OR accept the per-message drop on older peers; OR bump (Tier-2, coordinated). This is why the
    append-only `EmojiRef` enum (which today only has `Unicode`) cannot gain `Custom` for free — it rides
    the nested path.

    **STILL OPEN.** Remaining OLD-reads-NEW gaps:
    - A trailing `Message` FIELD an older peer doesn't know still hard-errors the `KIND_CHAT` body decode
      (the WIRE path has no truncated-trailing-field tolerance; the `store`'s `LegacyMessage` fallback
      covers only OLD rows on disk). New per-message info should ride a framed `content_kind` or a new
      top-level kind, not a trailing field.
    - The NESTED-ENUM BOUNDARY above (a new variant inside an existing legacy `Content` variant drops).
    - Already-noted facets: #33 (auto-delete wire form not cross-version), #2 (plaintext handshakes),
      #61 (attestation carries a `v1` token but has no negotiation).
    **DONE (Compat-M3, 2026-06-19) — the version-SKEW warning (the human-facing half).** Peers now exchange
    their wire-protocol VERSION and the UI warns when a NEWER one is seen. A monotonic
    `harmony_engine::PROTOCOL_VERSION: u32` (= 2, the V2-envelope / content-ext generation; **BUMP IT ON
    EVERY WIRE-FORMAT CHANGE**) is advertised in a new ephemeral `AppPayload::Version(VersionBeat{ protocol:
    u32 })` that rides its OWN append-only skippable kind `KIND_VERSION`=4 — so a pre-M3 peer SKIPS it via
    M1's existing unknown-kind path (`Ok(None)`), never breaking Tier-0. It is NOT a field on `PresenceBeat`
    (that would itself break cross-version presence decode — the very bug #93 fixes). Like presence the beat
    is ephemeral: NEVER logged, NEVER relay-observed. The runner sends it alongside each ONLINE presence
    heartbeat (`Engine::send_version`, drained in `beat_channel`). On receipt the engine records the sender's
    version per `(channel, identity)` and, when it is `> PROTOCOL_VERSION` and NEWLY ahead, emits a FLIP-ONLY
    `EngineEvent::PeerVersionAhead { channel, identity, peer_protocol }` (like `PresenceChanged`/`SpeakingChanged`
    — never per beat); the app marks the channel and shows a non-blocking, dismissible "a peer is on a newer
    version — update" banner. RECEIVER-SIDE ONLY: no sender-side down-conversion. M3 ships the MACHINERY; no
    warning fires today (every current peer is the same version) — it lights up once a future change bumps
    `PROTOCOL_VERSION` in a mixed deployment (exercised in tests with a synthetic higher-version beat, exactly
    as M1/M2 shipped their wire forms ahead of need). `MessageId` UNCHANGED. **Policy (settled in M1):** Tier-0
    core (chat/profile/presence) MUST always interop; Tier-1 additive kinds MAY degrade-skip on older peers
    but must never break Tier-0; Tier-2 breaking changes need a coordinated version bump. Any future envelope
    change MUST preserve the canonical `MessageId` content hash so ids stay stable across versions.

    **STILL DEFERRED (the upgrade beyond the ladder).** Sender-side DOWN-CONVERSION / capability NEGOTIATION
    (a sender avoids or transcodes a feature a specific receiver can't parse, rather than only the receiver
    skipping/placeholder-ing + warning) remains future work and ties into #61 (attestation carries a `v1`
    token but has no negotiation). The in-app AUTO-UPDATE the banner nudges toward shipped as #94.

94. **In-app SELF-UPDATE shipped (manifest + verified download + in-place install, NO signing key by
    Alex's choice); hardening and store-grade signing are still deferred.** Full description: `docs/releasing.md`. A release is
    cut by hand (Actions → release → Run workflow, bump patch/minor/major); `.github/workflows/release.yml` builds macOS
    (both arches), Windows (MSI) and Linux (AppImage + deb), then writes `harmony-update.json` (version
    + per-target asset name, size, SHA-256). There is no release key (Alex, 2026-12-08, the same as
    their FreeTube fork): the manifest is trusted because it comes over HTTPS from GitHub (requests
    and redirects held to GitHub hosts), so anyone who can publish a release can ship an update. The app (`crates/app/src/updates.rs`
    + the new `harmony-updater` crate) checks on start and every 6 h, reads the manifest, moves only to a strictly newer version, downloads this platform's asset in the
    background (cut off at the promised size, kept only if size + SHA-256 match), and offers
    "Restart to update": macOS swaps the app bundle, Linux renames the AppImage, Windows runs the MSI
    from a helper script after the app exits. Settings → Updates has "Download updates automatically"
    (default on) and "Check for updates". With no manifest on the newest release, a `.deb` install or a development build, it falls back to the v0 behaviour (a banner
    that links to the release page; the link is now built from the parsed version, never taken from
    the API response). STILL DEFERRED:
    (a) the per-OS install has NOT been run on real machines yet (CI cannot): the hand test in
        `docs/releasing.md` must pass on macOS, Windows and Linux after the first release;
    (b) paid code signing (Apple Developer ID + notarization, Windows Authenticode), which removes the
        first-install Gatekeeper / SmartScreen warning (updates do not need it); same gap as #29;
    (c) freshness: a party that can block GitHub can keep an app on an old version;
    (d) a release signing key (removed 2026-12-08 by Alex's choice; a working hybrid version is in
        PR #33's history): it would make a compromised GitHub account, token or workflow unable to
        ship an update on its own;
    (e) applying a downloaded update automatically at the next launch or quit (today it waits for the
        "Restart to update" click), a download progress bar, and release notes in the app;
    (f) Linux arm64 / Windows arm64 targets, a signed apt repository for the `.deb`, and a Windows
        installer that does not need elevation (per-user NSIS/MSIX).

## Latency / ping

95. **Call-scoped per-participant PING shipped; message-plane latency is NOT shown (would need an
    app-level ping = traffic).** Each call tile now shows an estimated RTT ("45 ms"), read for FREE off
    iroh's existing per-path RTT estimate on the attested MEDIA connection (`IrohTransport::media_rtt`
    → the selected path's `Path::rtt()`); the runner polls it ~every 2 s while a call is active and
    emits `EngineEvent::PeerRtt { channel, identity, rtt_ms }` (RUNNER-emitted, periodic — the engine
    never sees transport RTT, mirroring `SpeakingChanged`). NO new protocol, NO extra frames: the media
    connection exists ONLY during a call, so the ping is inherently CALL-SCOPED and clears on
    end-call / leave. DEFERRED on purpose: latency to a NON-CALL member (message-plane gossip, which is
    multi-hop store-and-forward, not a direct link) is NOT shown — there is no direct connection to read
    an RTT from, so it would require an app-level ping/echo on the gossip rail (added traffic + a new
    wire kind for a metric of dubious meaning over a multi-hop overlay). Also still deferred: jitter /
    packet-loss stats (the `call_stats` decode-error counter is the only loss signal today), and a
    relay-vs-direct path indicator (iroh `Path::is_relay()` is available but unsurfaced).

## Presence states + custom status + offline alerts

96. **Manual presence STATE (Active/Away/Dnd) + custom status shipped; some edges deferred.** A member's
    manual availability + an optional capped custom message rides an ephemeral `AppPayload::Status(StatusBeat)`
    on the NEW skippable kind `KIND_STATUS`=5 (`PROTOCOL_VERSION` bumped 2→3) — compat-safe (a pre-status peer
    skips it and shows the plain online dot) and DISTINCT from the signed `ProfileRecord.status` bio. It is a
    PRESENTATION overlay shown only while a peer is ONLINE; the auto heartbeat still decides reachability. The
    engine records it per `(channel, identity)`, reorder-guarded by `sent_ms`, and emits a flip-only
    `EngineEvent::StatusChanged`; the runner re-advertises on (re)connect + the version cadence; the app
    persists the choice in `Settings.{status_state,status_custom}`, colours the members dot
    (`helpers::member_dot`), shows the custom line (the "X went offline" feed line was removed 2026-12-24 at
    Alex's request: presence puts nothing in the feed). DEFERRED / chosen edges to revisit:
    - **App RETAINS a peer's last status across an offline blip** (rather than the dispatch's literal "clear on
      offline"): the combine logic (`member_dot`) HIDES the overlay while offline (offline wins), and the stored
      value is dropped only on `ChannelLeft`. This is deliberate — the engine's `StatusChanged` is FLIP-ONLY, so
      clearing on offline would lose a returning peer's unchanged status until they next CHANGE it (they DO
      re-advertise on reconnect, but not as a "change"). Retaining + hide-while-offline avoids that gap. If a
      hard clear-on-offline is ever wanted, also clear the engine's per-(channel,identity) status entry on the
      offline transition so the reconnect re-advertise re-emits.
    - **Offline feed line is positioned by WALL-CLOCK** (notices interleave into `build_feed` by
      `wall_clock_ms`), while messages sort by the Lamport logical clock; under clock skew a notice could land a
      line or two off its true position. Acceptable for an ephemeral, local-only nicety; a logical-clock anchor
      would need the engine to stamp the offline event (it does not — offline is a local presence inference).
    - **Status re-advertise rides the version-beat throttle** (`should_send_version` + `version_interval`,
      ~30 min) plus an immediate broadcast on change and a force on (re)connect. A late joiner who connects
      mid-interval and to whom no change/reconnect beat fires could wait up to the interval to learn a quiet
      peer's status. Fine for a rarely-changing hint; a dedicated `status_interval` was not added to avoid
      config surface. **RESOLVED (protocol v13):** status now rides every `MemberState` heartbeat, so a late
      joiner learns it within one presence interval; the throttle is gone.
    - **No status HISTORY / per-channel override**: one global status for all channels (the engine reports it
      per channel only because beats are per channel), and no "auto-away on idle" (manual only). Custom-status
      emoji is plain text (no shortcode picker like the composer's `:` menu).

## Identity / login (passkey, stay-logged-in, multi-device)

98. **DONE (identity v2)** — "stay signed in": an opt-in keychain factor whose KEK is a random secret
    in the OS secret store (`keyring` 4: macOS Keychain, Windows Credential Manager, Linux Secret
    Service over pure-Rust zbus; on macOS a user-only file `<data dir>/signed-in/<entry>` instead,
    `harmony_identity::FileSecretStore`, since 2026-12-11: the Keychain asked for the password
    after every update of an ad-hoc-sealed build, see docs/trust-model.md F18). The gate checkbox enables it; unchecking it on a password unlock
    removes it; Settings → Devices → "Sign out and quit" deletes the secret without unlocking
    (`LockedKeystore::forget_keychain`). Where no secret store exists the app falls back to the
    password. Trade-off stated in docs/trust-model.md F18.

99. **DONE except the passkey layer (identity v2).** One account on many devices now works: each
    device is its own MLS leaf under one account (layer 4), and a new device is provisioned by LINKING
    from an existing one (layer 3: a one-shot PQ-TLS channel, confirmation number, root + history
    handoff). What remains is layers 1–2, the synced passkey as an unlock factor (#10).

## Bug reporting

100. **In-app bug report SHIPPED (v1, pre-filled GitHub issue); automated triage DEFERRED.** A subtle
     always-present corner button (🐛) + the F2 shortcut open a pre-filled GitHub new-issue in the system
     browser (`open::that`): a `bug`-labelled issue with a short template plus auto-filled NON-sensitive
     debug info (build + `PROTOCOL_VERSION`, OS/arch — never keys/message content). Pure URL builder
     (`helpers::build_bug_report_url`, form-url-encoded, unit-tested); zero-infra (no backend/auth), works
     because the repo is public. STILL DEFERRED: (a) piping reports to an AUTOMATED triage job (e.g. a
     GitHub-issue webhook → a Claude job that searches for the bug) — needs an endpoint/automation the
     project doesn't have; (b) attaching RUNTIME LOGS (the app logs to stderr/`HARMONY_DATA_DIR`, not
     captured in-app — the user pastes them manually for now); (c) richer auto-context (recent feed/error
     state) without leaking message content; (d) a non-GitHub fallback for users without a GitHub account.
101. **DONE (media handshake timeout + concurrency cap).** Each media (`MEDIA_ALPN`) attestation handshake
     is bounded by `MEDIA_HANDSHAKE_TIMEOUT` (`transport/src/protocols.rs`, 10 s prod) at both the inbound
     `MediaProtocol::accept` and the outbound `connect_media` site, so a slow-loris peer cannot park a task
     forever. The NUMBER of concurrent not-yet-attested INBOUND handshakes is now capped too:
     `MediaProtocol` holds a semaphore of `MAX_CONCURRENT_MEDIA_HANDSHAKES` (32) permits, taken at the top
     of `accept` and released once the peer is attested (or the handshake fails / times out). A connection
     that arrives with every permit taken is closed AT ONCE with reason `media handshake capacity`, never
     queued (a queued task is what the cap bounds). Residual: a sustained flood can still keep honest
     handshakes out while it lasts (liveness, outside the threat model); there is no per-peer fairness.

102. **DONE (bounded SFrame per-epoch state).** The protector's send counters (`enc_ctr`) and receive
     replay windows (`recv_windows`) grew by one entry per `(epoch, kid)` forever. Now, after every epoch
     insert, the engine calls `SframeProtector::prune_unkeyed`, which drops each pair whose base key the
     provider no longer holds, so both maps are bounded by `MlsBaseKeyProvider`'s existing `2^E`-epoch
     window (256 by default; that window already bounded the base keys). The one-way bridge is unchanged:
     the protector asks its generic `BaseKeyProvider`, it never names `media-keys`. Nonce-safe: `seal`
     looks up the key before taking a counter, so a pruned pair can never seal again, and the provider now
     refuses to re-provision an epoch at or below one it evicted (`MediaKeysError::EpochEvicted`), so a
     pruned counter can never restart at 0 under a used key. Residual: the DURABLE reserve-ahead table
     (`MediaCounterStore`, one row per `(channel, epoch, kid)` that sent media) is still never pruned; it
     grows only on epochs where we actually sent media, and can be pruned the same way later.

103. **DONE (byte-bounded catch-up).** `Relay::handle_request` was frame-capped (8192) but not
     byte-bounded, so a window past the carrier's size (≈4 KiB gossip, 1 MiB direct at the time) could never
     be delivered and a far-behind peer stalled. Now every served batch is sized to its carrier with
     exact postcard accounting (`EngineConfig::catch_up_gossip_budget` = 3 968 B, under the measured
     4 057 B iroh-gossip payload limit; `catch_up_direct_budget` = 512 KiB), the oldest window first,
     with a `more` flag. A requester whose cursor advanced on a `more` batch asks the same responder
     again (direct: `CatchUpApplied::follow_up`; gossip: a follow-up broadcast), so catch-up always
     makes progress. A single frame larger than the budget is served alone rather than skipped
     (an MLS frame cannot be split); engine tests show the worst case (a max-size message on a
     30-scalar channel name) is a 3 672 B one-frame gossip batch. Shipped together with trust-model
     F1 (per-responder-run cursors), see `docs/trust-model.md`.

104. **Attestation binding cross-erase is LATENT until the datagram rail (sweep audit #1 L1).** The shared
     `VerifiedBindings` store (`crates/attestation/src/bindings.rs`) plus `forget_endpoint`
     (`transport/src/iroh.rs`) can, in principle, cross-erase a different live connection's binding —
     `record` has a conflict guard and keeps a clean bijection on rotation, so the store itself is sound,
     but the per-endpoint `forget` is not scoped to the owning connection. NO live impact TODAY: the
     consumers `identity_for`/`endpoint_for` are TEST-ONLY; the live media path tags each frame from its
     OWN per-connection handshake result, never from a shared lookup. It bites only once the deferred
     direct/datagram message-plane rail consumes `identity_for`. Fix when that rail lands: record only
     after `verified == expected`, and scope `forget` to the owning connection (ref-count or separate
     in/out maps). Tracked here (rather than only in the `18d1945` commit body) so the sweep's
     "fixed-or-deferred-with-an-entry" bar holds.

## Cross-OS bring-up residuals (Windows interop)

105. **DONE (private gossip topics)** — the gossip `TopicId` was `BLAKE3(v1-domain ‖ channel_name)`,
     so every peer worldwide on a channel called "general" shared one topic (stray dials, strangers'
     frames). Now `TopicId = BLAKE3-keyed(topic_key, v2-domain ‖ channel_name)` (`transport::channel_topic`)
     with a 32-byte random `TopicKey` minted by the founder (`runner`, OS RNG), persisted per channel
     (`store::ChannelTopicStore`, written BEFORE the group state; purged on leave), and handed to each
     joiner INSIDE the direct-channel `KxArtifact::Welcome` — so overlay access is granted exactly on MLS
     admission and invite links / connection strings carry no key. The joiner subscribes the overlay on
     Welcome and holds its `ChannelJoined` until the first gossip neighbour (or `connectivity_timeout`),
     so nothing broadcast in the gap is lost. The keyless v1 topic was REMOVED (no backward compatibility,
     per the 2026-12 refresh); `PROTOCOL_VERSION` 3→4. Limits: (a) a stored-key-less member is refused on
     rejoin (`RunnerError::MissingTopicKey`), never dropped onto a guessable topic; (b) the key is an
     overlay-ACCESS capability, not confidentiality (MLS already encrypts every frame), and since any
     member auto-admits whoever reaches it with a KeyPackage, a channel is still only as private as the
     addresses/invite links of its members (admission policy is separate work); (c) no key rotation —
     a removed member keeps the topic key (it can observe ciphertext sizes/timing, not content);
     (d) channels are still identified LOCALLY by name, so one peer cannot be in two same-named channels.

106. **A VPN on one peer scrambles iroh path selection (cross-OS bring-up).** With a VPN active on the
     Mac, the two peers — even on the same LAN, physically adjacent — failed to complete a usable path
     (gossip dials time out, RTT shows 7000–9999+ ms, calls carry no audio/video): iroh advertises the
     VPN tunnel's addresses, the peer can't reach them, and direct hole-punch + relay selection degrade
     badly. Disabling the VPN fixes it. The real fix is candidate-address hygiene — filter / de-prioritise
     unreachable VPN-tunnel addrs, or let the user pin a relay / force the relay path when direct fails —
     ideally upstream in iroh's net-report, or via a `transport` policy. Low priority (a VPN is an opt-in
     user choice and a clear workaround exists). Surfaced during the macOS↔Windows cross-OS bring-up.

## Post-quantum cryptography (see docs/post-quantum.md)

107. **RESOLVED (protocol 16): signatures are hybrid Ed25519 + ML-DSA-44; iroh endpoint keys are not.**
     Every harmony signature (MLS leaves and messages, the signal lane, account logs, device certs,
     revocations, profiles, media attestation) is `harmony-sig`'s hybrid: Ed25519 ‖ ML-DSA-44 over a
     labelled message, both must verify (docs/post-quantum.md §3). MLS runs the draft suite
     `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` with harmony's provider giving the
     ML-DSA-44 code point the hybrid meaning. What remains:
     - **iroh endpoint authentication is still Ed25519** (TLS raw public keys; iroh offers nothing else).
       The media attestation binds an endpoint to a device with a hybrid signature, so a forged
       endpoint key impersonates a network address, not a person. Needs upstream.
     - **Code points are local / provisional.** `0x0052` is OpenMLS's provisional value for the draft
       suite, and the hybrid reading of its signature code point is harmony's own; an IANA assignment
       (or a standard hybrid MLS signature) means a coordinated wire break.
     - **ML-DSA-44 (category 2), not -65/-87,** to keep the per-message cost at ~2.4 KB. Moving is a
       local change in `harmony-sig` and the `core-types` size constants.
     - **Implementation assurance:** RustCrypto's `ml-dsa` 0.1 is pure Rust and not formally verified
       or audited.
108. **Large channels: PQ commits and Welcomes outgrow their carriers.** With X-Wing keys and hybrid
     signature leaves (~13 KB per leaf in the ratchet tree), an add commit is ~33 KB at 2 members,
     ~54 KB at 16 and ~113 KB at 64; a Welcome ~31 KB / ~215 KB / ~834 KB. `GOSSIP_MAX_MESSAGE_BYTES`
     is 256 KiB, so add commits stay deliverable up to 186 members (measured with `--example
     scale_perf`: the 187th add's commit is 262,816 bytes), and `MAX_DIRECT_BYTES` is 4 MiB, so
     Welcomes reach about 310. **Guarded since PR #36:** the engine checks every staged commit and
     Welcome against `EngineConfig::{max_commit_frame_bytes, max_welcome_bytes}` (the carrier caps
     less framing room) and, when one is over, discards the staged commit and returns
     `EngineError::CommitTooLarge`; the runner drops the queued invites and the app shows a notice
     (`EngineEvent::MembershipChangeTooLarge`). So an oversized add no longer forks the committer
     (it used to merge a commit no peer could receive); the space just stops growing at the cap. The persisted group state is ~3 MB at 64 members and is
     rewritten once per dirty batch, which per-key MLS storage (B2) addresses. Options for larger
     channels: commit and Welcome by reference on the blob rail (broadcast a hash, fetch the bytes),
     path-less add commits (`add_members_without_update`, smaller but less PCS), or a larger cap.

## Identity v2 residuals (see docs/identity.md §12)

109. **Leaf credentials are not refreshed after a rotation.** A device that rotates in place
     (`Keystore::rotate_with_phrase`) re-certifies itself under the new root, but its existing leaves
     still carry the old `DeviceCredential` (old log + cert). Peers accept its frames because the
     engine checks validity against the cached account record, not the leaf; but the leaf itself
     stays stale until an MLS Update swaps the credential, which is not built. (Every OTHER device is
     retired by a rotation by design and must be linked again.)
110. **Account records ride inline, bounded by tight log limits.** Hybrid keys made a one-device
     record ~7.8 KB, so the announce cap is now `harmony_account::MAX_RECORD_BYTES` (224 KiB, under
     the 256 KiB gossip cap) and the record limits were cut to fit it: `MAX_ROTATIONS` 16 (was 64),
     `MAX_REVOCATIONS` 32 (was 256), `MAX_CREDENTIAL_BYTES` 80 KiB. An account that rotates more
     than 16 times or revokes more than 32 devices is refused. Moving records to the blob rail (like
     a long message) would lift these limits.
111. **Revoked leaves wait for the designated member.** Frames from a revoked device are dropped at
     once by every peer that holds the record, but its leaves are removed only when the designated
     member (the lowest-leaf valid device of the affected account, else the lowest overall) next
     ticks. If that device stays offline, the leaf lingers (encrypting to it continues). A fallback
     designee after a timeout would close this; it must keep the single-concurrent-commit invariant.
     **Oversized removals (PR #36):** if the designated member's removal commit would not fit its
     carrier (#108), it is not sent. The engine emits `EngineEvent::RevokedDevicesNotRemoved` and the
     app shows a security warning, then retries on the next epoch change. Until the removal goes
     through, those devices can still DECRYPT new traffic, although their own frames are dropped. So
     this is a confidentiality failure, not just a failed change. The add guard keeps rosters below
     the size where a removal commit (path only, no KeyPackage) stops fitting, so this should not
     fire today. A space that grows past that size by another route would need the blob-rail commit
     option in #108.
112. **Recovery does not learn the newest log first.** `Keystore::recover` is offline: it rotates one
     past the highest sequence it knows (0 on a fresh install). If an earlier recovery already
     rotated further, the new device sits under a retired root and peers drop its frames; the app
     does not yet re-run recovery against the newer log it then sees. Also not built: a QR code for
     link codes, an OS deep link for `harmony://link/`, and transferring profile / custom-emoji caches
     over the link (they refill from peers).

## Spaces and channels (see docs/core-architecture.md §8)

116. **Channels are a first cut: no roles, no private channels, one call per space.** A space is
     one MLS group and its channels are `Content::Channel` ops (protocol v14). Not built yet:
     - **Roles** are built (#118 below).
     - **Private channels.** Every member of a space receives every channel's traffic. A private
       channel would be a separate MLS group scoped to the space.
     - **Per-channel voice.** The call is space-wide (call lines show in `#general`); a voice
       channel would key the call by `(space, channel)` on the media plane.
     - **Ordering and categories: first cut shipped (protocol 17).** `ChannelChange::{Topic,
       Arrange}`, creator-only until roles. No un-delete; a category has no settings of its own.
     - **Lazy windows: BUILT** (store schema 5). The app loads the space-wide ops plus the newest
       page of each channel and pages older ones in on "Show older messages". Residuals: the
       mention inbox lists only mentions in loaded pages (the badge still counts every unread
       one, up to `BADGE_SCAN_LINES`); there is no search across unloaded history; and messages
       that arrive during a session stay loaded until restart. Community features: the pins
       panel lists only pinned posts that are loaded, a thread shows only the replies in loaded
       pages of its channel, and search covers loaded history only.
     - **History for new members: first cut shipped (protocol 17).** The admitter sends a sealed
       state bundle beside the Welcome (all space-state ops + the newest 500 other ops). A
       per-space switch (`PolicyChange::ShareHistory`, content kind 11) turns post history off:
       until roles, ANY member may switch it off and it stays off (privacy-safe direction; an
       honest admitter then sends state only, a malicious one could ignore it, as it could leak
       history by any other means). Security review of PR #35 (2026-12-07), still open:
       - **Forged history spreads.** Bundle ops carry no signature of their original author, so
         the admitter can invent posts and state attributed to anyone. Once stored they cannot be
         told from MLS-authenticated ops (the "shared by X" notice is one line, not a per-message
         mark), and when the newcomer later admits someone, or links a device, it re-bundles them,
         so a forgery is re-vouched by an honest member. Cheap mitigation: store a provenance flag
         on bundle-applied ops, render them as shared, and do not re-bundle ops not received
         under MLS (or keep the original voucher). Real fix: ship each op's original MLS
         FramedContent signature by the author's leaf so a newcomer verifies authorship itself.
       - **Never derive authorization from bundle ops.** Roles, bans and private-channel
         membership must live in the MLS group context (`SpaceContext`) or in MLS-authenticated
         ops only, never in a fold a bundle can feed.
       - **Filter by access once private channels land.** `state_bundle_body` takes the newest
         ops across ALL channels; the private-channels PR must exclude channels the newcomer
         cannot read, or the bundle widens access.
       - **Lamport jumps.** `apply_state_bundle` observes each entry's logical clock before any
         check, so an admitter can push the newcomer's clock near `u64::MAX` (as one live message
         from any member already can). A sanity bound on logical-clock jumps would cover both.
       Also not built: per-op author signatures (the joiner trusts the admitter for pre-join history); file BYTES
       for attachments in that history are fetched on demand, not auto-fetched; and a member
       admitted while the bundle exceeds its 752 KiB budget gets the state ops and as much recent
       history as fits.
     - A post may name a channel that does not exist (yet); it is kept and replicated but hidden,
       and it shows once a matching create arrives. A delete is final, so its posts stay hidden.

## Invites v2 (see docs/protocol-flows.md §2)

117. **Invites v2 is built; these parts are not.** Spaces have random 32-byte ids, a space
     context in the MLS group context (name, description, tags, invites, approvals, a `roles`
     slot), hybrid invite keys checked at admission, approval mode, and a preview card.
     Not built yet:
     - **Roles** now gate the context (#118 below).
     - **Invite links shown again.** The seed is returned once when an invite is made and is
       not stored, so an invite cannot be copied again later (make another, revoke the old).
     - **Discover has one source.** The Discover dialog (`app/src/discover.rs`) lists spaces
       whose invite links were posted in your spaces (plus an embed with a Join button under
       any post that carries a link) and DOMAIN-VERIFIED spaces: a space may claim a domain
       (`SpaceMeta.domain`), shown as "✓ example.org" only when `_harmony.<domain>` TXT lists
       the space (`v=harmony1 space=<hex>`), and a domain may publish invites
       (`v=harmony1 invite=<link>`) so people join by typing it (`core-types::domain`,
       `transport::lookup_domain`). Not built: a contacts' showcase (spaces your contacts
       choose to list, a new signed record), nearby spaces over mDNS, and subscribed curated
       feeds with block lists. A shared link stays listed after its invite expires; the
       preview then simply gets no answer. Domain checks use plain DNS over UDP (no DNSSEC,
       no DoH), so an on-path attacker can fake the mark AND swap the invite behind "join by
       typing a domain"; the app only warns when a domain's invite leads to a space the same
       records do not list. DNSSEC validation or DoH is the real fix. Answers are cached for
       5 minutes per view. "No TXT data" is recognised by the resolver's error text (harmless
       if it changes: the lookup then shows no mark). Not tested against live DNS (the build
       sandbox has none). Space names refuse check-mark glyphs so a name cannot imitate the
       badge.
     - **Space icon.** Built: Space settings → Overview → Picture (needs Manage space;
       `RunnerHandle::set_space_icon`, runner `loop_state/space_icons.rs`). The runner crops,
       scales to 256 px and re-encodes as PNG, so no metadata of the original travels; every
       member refuses a context whose icon is not a PNG/WebP/JPEG of at most 256 KiB
       (`validate_space_icon`). Members fetch it from learned peers of the space (one at a time,
       backing off from 20 s to 10 min) or from the relay's file buffer, and keep it out of the
       blob GC while the context names it. Not built: the icon in an invite PREVIEW (the
       `SpaceCard` carries the reference, but a non-member has no provider to fetch it from),
       animated icons, and a crop/zoom step before upload (it is a centre crop). Saving the icon
       is a whole-`SetMeta` edit like the Overview form, so an icon change re-originated after
       losing its epoch to a concurrent rename puts the old name back.
     - **Declines do not refuse.** A logged `Decline` hides the request; the joiner keeps
       asking (and a later ask logs a fresh request) until its invite expires or is revoked.
     - **A join waits for a retry after approval** (`JOIN_WELCOME_WAIT`, 90 s) unless the joiner
       pastes the link again; the admitter does not hold the KeyPackage until approval lands.
     - **The name hint of a pending join is not persisted;** after a restart a pending join
       shows the short id until it completes.
     - **The card is unsigned:** it is whatever the answering member reports. Any member can
       lie about the name or size; the real context arrives with the Welcome.
     - **Join-request spam.** Accounts cost nothing to make, so a holder of an approval-mode
       invite can log one `Admission::Request` per fresh account per member per hour
       (`JOIN_REQUEST_REPOST`). No per-invite cap on logged requests yet.
     - **Context size.** At most 64 invites and 64 approvals; used-up invites, and invites expired
       for over 7 days, are pruned by the next edit. A big context grows every commit and Welcome.

## Roles and permissions (see CLAUDE.md "Roles and permissions")

118. **Roles are built; these parts are not.** A space has an owner, ranked roles with
     permissions and colours, and an `everyone` set, all in the space context's `roles` slot;
     every member's engine checks each context change and each logged op against it. Not built
     or knowingly loose:
     - **Bans are built (protocol 23)**: `SpaceContext::banned`, checked by every member on
       every add (`authorize_commit`) and by admission; the banning commit removes the
       account's devices. Loose ends: a ban is per ACCOUNT, so someone banned can come back
       with a NEW account and a valid invite (revoke the invite they used, or turn approval
       on); a ban does not reach the space's private channels (each is its own space, ban
       there too); the list is capped at `MAX_BANS` = 256 (it rides every commit and
       Welcome); bans carry no reason and nothing shows who banned whom beyond the
       Members list; a banned account's role assignments stay in the table (harmless, it
       cannot act); an honest admitter's `already_member` treats an account whose every
       leaf is DEPARTING as a member, so `authorize_commit` lets a member add a new device of
       an account that left without an invite (honest admission refuses it; the guard has
       no knowledge of departures). A ban checks the OLD context's role table, so a member
       who is promoted and bans in one commit is refused (two commits).
     - **Moderator removal needs a higher rank** (protocol 23): `Content::Moderate` names the
       target's author and needs `RoleTable::may_moderate`. A moderator still sees no audit
       trail of removals (below).
     - **A departed or revoked device of ANOTHER account is removed only by someone who may
       kick it** (the owner, or a higher-ranked member with Remove members), because every
       member must be able to check a removal without local knowledge. While no such member
       is online the leaf stays (it still receives keys). Carrying the revocation record in
       the commit would let any member remove a revoked leaf.
     - **Manage emoji and share screen** bits are reserved (8, 15) but nothing checks them: only
       an emoji's adder can remove it, and anyone in a call may share.
     - **Join calls gates the logged `Call` op only.** The media plane does not check it, so a
       modified client can still send audio to a call it could not announce.
     - **An owner cannot leave a space that has other members** until they transfer
       ownership or delete the space (`EngineError::OwnerMustTransfer`); the app's Leave dialog
       sends them to Space settings → Danger zone (#119). An owner whose every device is lost recovers
       the account (identity v2) rather than the space choosing a new owner.
     - **Assignments of members who left stay in the table** (they are harmless and capped at
       `MAX_ROLE_MEMBERS` = 256 accounts, 50 roles); nothing prunes them yet.
     - **Any member may still drop an invite that has an expiry or is used up,** because the
       check has no clock. (Counting an invite use, and dropping an approval, now need the
       matching add in the same commit.)
     - **No per-channel overrides.** Permissions are space-wide; private channels (#116) will
       bring a per-channel audience.
     - **The newcomer history bundle and device-link history are not re-checked** against the
       roles of the epoch each op was sent in (that table is gone). They are only as trustworthy
       as the member who supplied them, which is already the stated rule for bundles.
     - **Switching newcomer history back on.** `PolicyChange::ShareHistory(false)` now needs
       Manage space, but the policy is still a folded op that stays off once set. Making it
       reversible means moving it into the space context (authority must not come from a fold a
       bundle can feed), which is a context-layout change of its own.
     - **A bundle's ops are not filtered by the CURRENT role table on receipt,** on purpose:
       a channel created by a member who has since lost Manage channels must still reach a
       newcomer, or the newcomer's channel list would differ from everyone else's. The admitter
       can name any author anyway, so the check would add no security.
     - **Private channels are a first cut** (`ChannelChange::Private`): the parent space's
       members can see that a private channel exists and who was invited to it (not its name
       or content); there is no unlink op; and membership is managed in the private channel's
       own space (approve to add, kick to remove).
     - **Voice channels are enforced (protocol 23)** on send (`Engine::is_voice_channel`) and
       in the call fold (a join outside a listed voice channel is ignored by every view); the
       `#general` room is gone. The inbound path still STORES such an op (dropping it would
       depend on whether the channel's create arrived first), and the runner's room filter
       (`note_call_op`) still believes it, so a modified client that "joins" a text channel
       only gets its own frames dropped by members of real rooms. A voice
       channel has no user limit, no "who may join" permission of its own (Join calls is
       space-wide) and no separate bitrate; a space created before this change (or by
       another client) has no voice channel until someone with Manage channels creates one.
     - **Per-channel calls share the space's media plane.** A member in any call of a space
       still dials every member and receives every room's frames; the runner only drops the
       ones from another room. Dialing only one's own room (and a per-room key) would save
       bandwidth and make a room private; today a private channel is the private call. A
       peer who drops out of a call without a `Leave` op stays listed until they go offline.
       Rooms are per ACCOUNT: two devices of one account cannot be in two rooms of a space
       (the older device hangs up); per-device rooms would need the device in the call op.
       A `Join` for a channel that does not exist or was deleted is stored like a post in
       one, but never counted by the fold (deleting a voice channel ends its call for every
       view). Call ops never ride
       a newcomer's history bundle, so a newcomer sees a running call only once its members
       announce their room again (they do, on the roster change) and sees no call lines from
       before it joined.
     - **Inviting to a private channel is two steps that can half-fail** (approvals in the
       child, then the link in the parent): a failure in between leaves approvals with no
       link, and pressing Invite again recovers. Removing someone from a space does NOT
       remove them from its private channels (each is its own space; the dialog says so).
     - **Role changes are commits,** so they share the one-commit-at-a-time gate (#5): two
       managers editing at once means one edit is re-originated by the runner after the other.
     - **No audit log** of who changed which role or removed which message (the `Moderate` op
       names its author, but the app shows nothing).

## Space administration (see CLAUDE.md "Deleting a space" and "durable commit buffer")

119. **Async ownership transfer and space deletion are built; these parts are not.**
     Ownership moves by an ordinary roles commit, so the new owner need not be online; a
     space is deleted by the owner's `ContextEdit::Delete` (`SpaceContext::deleted`, final,
     checked by every member); and COMMIT frames survive a restart of the peer buffering
     them (`RELAY_COMMITS`, store schema 12), so a change made while everyone else was
     offline is not lost when its author quits. Not built or knowingly loose:
     - **Offline past the relay TTL (3 days).** A member who misses a commit for longer than
       every buffering peer's TTL can never catch up (unchanged from before; it needs a
       re-add). A deleted space lingers, hidden, for exactly that window and is then
       forgotten, so a member who comes back later than that sits in a dead space whose
       history it still holds, stuck "Catching up". A periodic re-announce of the deletion
       or a "this space looks abandoned" prompt would cover it.
     - **A deletion is honest-client erasure.** Every member's app wipes the history it
       holds, but a modified client keeps whatever it saved, and blobs other members already
       fetched stay in their blob stores until the GC drops the unreferenced bytes.
     - **Private channels are not deleted with their parent.** Each is its own space with its
       own owner; the owner deletes it separately.
     - **The linger clock is the earlier of the deleter's timestamp and when this device first
       saw the deletion in this run;** a restart during the window restarts "first seen", so
       the window can stretch by up to one window per restart when the deleter's clock runs
       slow. It never shrinks below what the deleter's clock says.
     - **Only commits are durable in the relay buffer.** Application frames stay memory-only
       (redundant across online peers, and most of the traffic): a message sent while
       everyone else is offline still needs its author online when the others come back.
     - **Concurrent admin changes across a partition** (two commits at one epoch made while
       apart) are the multi-commit boundary (#6): the later arrival is dropped as stale and
       its author must redo it.


## Space relay (see docs/relay.md)

120. **The always-on relay is a first cut.** Built: one WebDAV folder per space (Nextcloud
     share link or a generic login), sealed under the topic key, both modes, acks and
     pruning, the server-clock commit window. Not built or knowingly loose:
     - **Joins through the relay (docs/relay.md §8) are built, with these limits:**
       - An invite that carries the relay link (on by default, Alex 2026-12-23) gives whoever
         holds the invite what a removed member has: they can reach the folder (delete or fill
         it, see sizes and timing), never read it. Revoking the invite does not take the link
         back; replace the share link by hand if a link leaked. Invites posted publicly should
         leave it out (the switch in the invite dialog).
       - Every invite's topic-key check stops an invite holder or contact from welcoming the
         joiner into a fake group, but NOT someone who knows the topic key (a removed member
         who also sees the joiner's KeyPackage). Joins with no invite link (a private
         channel's approved invitee, a linked device) carry no check.
       - Statuses ("waiting for approval", "refused") and claims in a join folder are hints
         anyone holding the invite could forge. A forged status only changes what the joiner's
         screen says; a forged claim delays the join until it goes stale (10 min).
       - Members read only the join folders of LIVE invites (the newest 8 per space). A
         request left under a revoked or expired invite stays until its joiner withdraws it
         (a few KB). Join folders do not count toward the space folder's size cap.
       - Two members admitting at once is narrowed by a claim with a 5 s settle check, not
         ruled out (WebDAV has no atomic create); a race, or a direct admitter racing a relay
         admitter, is the ordinary two-commit conflict the resolver settles; three or more is
         the #6 boundary.
       - The Welcome in the folder is rewritten from the admitter's mailbox for 7 days. If the
         admitter never comes back and someone deletes the Welcome file, the seated joiner
         cannot get in until it does (no other member holds that Welcome).
       - The relay's operator learns the joiner's address and when it polls, as it does for
         members.
     - **Messages, unlike commits, still expire.** A device away for longer than the
       retention rejoins the conversation but does not get the messages it missed from the
       relay (only from a peer's store-and-forward buffer, if one still holds them).
     - **The upload queue is in memory.** A frame that could not be uploaded (relay down)
       is lost if the app quits before the relay is back; in `DepotOnly` mode that message is
       then never delivered. A durable outbox would fix it.
     - **Metadata.** The server sees per-space folders, how many runs and devices write,
       sizes and timing (docs/relay.md §2). No padding or cover traffic.
     - **Commits stored after the 15 s window are stale** (docs/relay.md §4), the #6 boundary.
     - **No read-only or public-read setting**: everyone needs write access to send.
     - **A departed or removed member keeps the share link** and the old topic key
       (docs/relay.md §7): they cannot read anything sent after, but can still see file sizes
       and timing, open the outer seal, and delete or fill the folder (availability, not
       confidentiality). Today a member with Manage space gets a feed line on each removal and
       replaces the link by hand (new link for the same folder, delete the old one). FUTURE
       WORK to close it: rotate the link automatically on removal (needs the Nextcloud sharing
       API with an account credential, which must never go into the space, so it would run on
       an owner's device that keeps that credential locally), and derive the outer seal from
       the current MLS epoch's exporter instead of the topic key so a removed member also loses
       the frame boundaries.
     - **The size cap only binds Harmony clients.** Anyone holding the link can fill the
       folder with another tool; members then delete what is over the cap and fall back to
       peers, but the real limit is a Nextcloud quota on the share owner's account.
     - **A device that never returns pins commit files** (they stay until every roster device
       read them, so a long-absent device can catch up) until it is removed from the space or
       the size cap needs the room; the cap wins, so a device away while the folder was full
       may still be stranded and must catch up from a peer.
     - **Files through the relay (docs/relay.md §9) are built, with these limits:**
       - The upload queue is in memory: a file whose upload had not finished when the
         sender quit is not resumed (its chunks are deleted as abandoned after a day). Only
         the sender uploads; a member who later holds the file does not re-buffer an
         evicted one.
       - Every member's client downloads every buffered file a live message references (so
         the copy can be deleted once all devices hold it). There is no per-device "only
         small files" setting yet; a device that never downloads keeps a file buffered until
         the retention or the budget removes it.
       - Over the budget the OLDEST files go first (Alex agreed 2026-12-24). A member who was
         away while many files were sent may find the early ones evicted; they then need the
         sender online, as before.
       - Anyone holding the share link can delete buffered files or fill the media folder
         (availability). A former member still holds the seal key, so every download is
         checked against the referencing post's BLAKE3 hash; a file that fails is deleted and
         left alone for an hour.
       - The budget binds Harmony clients only, like the message cap.
     - **A deleted space's relay is not cleaned up** (the folder stays until retention).
     - **The relay is per space, not per private channel** (each private channel is its own
       space and needs its own relay).

121. **Security audit residuals (December 2026, docs/security-audit-2026-12.md).** Fixed in the
     audit: commit update paths that change a leaf's account (A1), a forged relay commit that
     discarded the real one (A2), Lamport saturation (A3, trust-model F8), the encoded
     Nextcloud account URL (A4). Open:
     - **Backdated emoji adds (B1).** The first `Add` of a custom emoji name by `(logical, id)`
       wins, and `logical` is the sender's choice, so a modified client takes an existing name.
     - **Revoked devices can still commit (B2)** until the designated member removes their leaf
       (#111): the guard uses no local revocation knowledge, by design.
     - **The relay URL may name loopback or LAN hosts (B3)**: a member with Manage space makes
       every client send PROPFIND/GET there. Writes still need a Harmony-only WebDAV listing.

## Media privacy

122. **Photo/video metadata cleaning (`harmony-scrub`, app `media_prep`) is lossless, not a
     re-encode.** Every attached photo and video is cleaned before upload; what it does not do:
     - **HEIC is converted to JPEG only on macOS** (the OS's `sips`, no HEVC decoder of ours, for
       licence/patent reasons). Windows and Linux send the HEIC itself with its Exif/XMP emptied;
       a receiver whose webview cannot show HEIC gets the Save card. Converting there needs an OS
       codec (Windows WIC + the HEVC extension) or a bundled decoder.
     - **Video telemetry tracks** (GoPro `gpmd`, `camm`, Sony `rtmd`) can carry GPS per frame; they
       are detected and the sender is ASKED, not stripped (dropping a track means rewriting the
       sample tables). Apple `mebx` timed-metadata tracks are not recognised at all.
     - **Formats we cannot clean** (TIFF, camera RAW/DNG, JPEG XL, anything malformed) are not
       sent silently: the sender gets "Send anyway / Don't send".
     - **Dropped, not kept:** a JPEG's embedded motion-photo video and HDR gain map (they live after
       EOI or in APP segments), MPF extra images, and every Exif tag but Orientation.
     - **Not removed:** what the pixels or audio themselves reveal, encoder/library strings inside
       codec bitstreams, and a video's per-track `hdlr` names. File NAMES are sent as chosen.
     - The app still reads a whole file into memory before the size check (300 MiB cap).

## Direct messages (see docs/direct-messages.md)

123. **Direct messages, part 1 (protocol 26) leaves these for later:**
     - **Relay folder: no budget of its own.** Envelopes share the route folder's message cap,
       and a conversation's frames and files use the borrowed folder's caps (`max_mb`, `media_mb`)
       like a space would; nothing reserves room for direct messages or deletes an envelope on a
       delivered receipt. A conversation also polls the folder like a space does (one more link
       per conversation).
     - **No delivered / read receipts** (planned `KIND_RECEIPT`); "sent" means it reached a
       live overlay of a route space, as for space messages.
     - **Calls and screen share** are not offered in a conversation.
     - **No personal relay folder** for notes to self between one's own devices; with no shared
       space with another of one's devices a note stays on this device.
     - **The block list is local** (`DirectPolicy`, kept by the app) and is not synced across
       one's own devices.
     - **Re-requesting while a conversation is active** (the peer deleted theirs) makes a second
       conversation; nothing merges the two. Either party may also remove the other's leaves
       (the guard allows any party), which ends the conversation for them; there is no UI for it.
     - **Crossing requests** settle on the smaller id only when each side's request reaches the
       other; a request lost on one side leaves two conversations until it is re-sent (6 h).
     - **Spaces founded before protocol 26** do not grant `SEND_DIRECT_MESSAGES` to everyone (their
       stored role table predates the bit), so requests through them need an owner to turn it on.
     - **Carrier metadata:** route members see envelope sizes and times, and which envelopes share
       a tag within one UTC day on one route; a gossip neighbour sees which endpoint first sent an
       envelope (docs/direct-messages.md §7).
     - **The direct lane can be flushed.** A route member can fill the anonymous 8 MiB per-space
       lane with junk that carries valid proofs and push out every pending envelope (oldest
       first), and can make every member try up to 16 X-Wing decapsulations per Request-lane
       envelope. Envelopes already ride gossip, so one is at most 256 KiB; a per-neighbour rate
       limit or a fair share per source endpoint would bound this. Live delivery and the relay
       folder are not affected by the lane (the folder has its own cap, `max_mb`).
     - **K never rotates.** A device removed from the conversation (revoked, stolen) keeps the
       key, so it can still compute the daily tags and the borrowed folder's names and keep
       seeing sizes and timing (not content: the MLS group moved on) for the conversation's life.
       Rotating K needs a new conversation id or a K carried in the group context.
     - **Previous-epoch proofs.** A member just removed from a route space can still make valid
       carrier proofs under the previous epoch's key until the next commit (the same grace as
       signals); it can only spend carrier buffer space.
     - **The other party can welcome our new linked device.** When a sibling asks to join, the
       other party may add it before one of our devices does; it then joins the right group
       (the context names only the two accounts) but may briefly miss our other devices' view.
       No third party can get in.
     - **The anonymous envelope writer lives as long as the link**, and its uploads go up in the
       same job as the device's own frames, so folder timestamps can still tie them together. A
       fresh writer per envelope and a separate, jittered upload would hide it.

## Notifications

124. **OS notifications are never withdrawn once their message is read (Alex, 2026-12-30).** The
     app posts each one with `notify_rust::Notification::show` (`crates/app/src/notify.rs`) and
     keeps no handle, so a notification whose message was later read, on this device or on
     another linked device (read marks sync, R17), stays in macOS Notification Center (and the
     Windows Action Center / a Linux daemon's history) until the person clears it. A fix keeps
     the handle (or an identifier) per channel and withdraws them when the channel's read mark
     covers the message: `notify-rust`'s handle can `close()` on Linux only, so macOS needs
     `UNUserNotificationCenter` `removeDeliveredNotifications(withIdentifiers:)` (which needs a
     bundle-identified, notification-authorized app) and Windows a toast tag/group removal.
     Low priority; revisit together with iPhone push notifications (phone alerts design), which
     need the same "withdraw when read elsewhere" rule.
