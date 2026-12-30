# The sync model: what must converge, how, and under which conditions

This is the reference for how state moves between devices in harmony-chat and which rule
decides each conflict. It states, per kind of data, an obligation (a property every device
must reach), the carriers that can deliver the data, and the rule that merges it, and it
lists the configurations the rules must survive. The TLA+ modules in
[`spec/tla`](../spec/tla) check the rules that are easy to get wrong.

**Keep it current.** Every change that adds or changes a carrier, a kind of replicated
state, a merge rule, an acknowledgement, a download or a fetch must update this file in
the same PR: the inventory row, the follow-up table, the configuration dimensions if a new
one appears, and the TLA+ module if it touches one of the modeled rules (CLAUDE.md, "Sync
model"). CI runs the model checker on every PR (`.github/workflows/ci.yml`, job `tla`).

Status (2026-12-25): rules R1, R2 (per device, implicit), R4 and R6 are built; decisions D1
to D6 are adopted (Alex, 2026-12-24) and D1, D2 and D6 are built; the rest are listed under
[Adopted, not yet built](#adopted-not-yet-built). 2026-12-26: R18 (healing a split) is built.
2026-12-28: R19 (profiles are the account's: pictures level-triggered) is built.

## 1. System model and notation

### Actors

- 𝒜 is the set of accounts. D(a) is the set of live devices of account a, as certified by
  its account record, and 𝒟 is the union of all D(a). acct : 𝒟 → 𝒜 maps a device to its
  account.
- 𝒮 is the set of spaces. A direct conversation is a space whose context names its
  accounts; a note to self is the one-account case.
- e ∈ ℕ is an epoch of a space. R(s, e) ⊆ 𝒟 is the set of leaves (devices) of space s in
  epoch e, and ctx(s, e) is the agreed space context (meta, invites, roles, bans, relay,
  deletion).

Authorship is per account. Leaves, media keys, acknowledgements and soft state are per
device.

### Local state of a device d

| Component | What it holds | Replication model |
|---|---|---|
| G_d(s) | MLS group state: epoch, tree, ctx(s, e) | Agreement: one linear chain of commits per space |
| L_d(s) | The op log: a set of ops | Delivery: grow-only set, minus erased and expired ops |
| B_d | Blob store: a set of BLAKE3 hashes | Availability: fetched on demand by hash |
| P_d | Record cache: profiles, account records | Register per account with a total order |
| Σ_d | Soft state: presence, status, typing, screen share, watchers | Ephemeral, newest beat per device wins, refreshed by heartbeat |
| U_d | App settings: read marks, verified marks, volumes, notification levels | Read marks: per channel, the ops read named by author device and number (R17); person settings: note to self, newest per key (R17); the rest stays in the device file |

### Ops and views

An op is o = (a, s, c, ℓ, k, b): author account, space, channel, Lamport logical time,
content kind and body. It is encrypted in exactly one epoch e(o). Its id is a hash over the
wire bytes (CLAUDE.md, "Every logged message rides `KIND_CHAT`"), and ops are totally
ordered by key(o) = (ℓ, id(o)).

What a person sees is a fold V_d = F(L_d) in `harmony-model`. F depends only on the set of
ops, not on their arrival order (`every_fold_is_independent_of_arrival_order`).

### Carriers

A carrier is any path by which state moves between devices.

| Carrier | Moves | Authenticated by | Retention |
|---|---|---|---|
| Gossip, live | commits, ops, profile and account records | MLS sender of epoch e(o) | none |
| Peer buffer and catch-up | the same frames, replayed | MLS | 3 days or 64 MiB in memory; commits durable |
| Relay folder (depot) | the same frames, sealed | MLS inside the seal | until every roster device acked, 30 days, size cap |
| Newcomer state bundle | space-state ops plus the newest 500 ops | the admitting member only | one-shot, at join |
| Link history | the whole log | the linking device | one-shot, at link |
| Direct-message route | conversation frames | the conversation's group, carried by route spaces | 14 days, 8 MiB per space |
| Signal lane | member state, typing, watching, media reach, acknowledgements | leaf signature, epoch e or e − 1 | none (repeated) |
| Repair from a member's copy (R16) | ops in an inner gap, from any member's log, over the signal lane | the author's link in the next op (MLS), not the member serving it | the serving member's log |
| Blob fetch | file, avatar, emoji and icon bytes | BLAKE3 hash | while referenced |
| Relay file buffer | file bytes in sealed chunks | BLAKE3 hash | budget, oldest first |
| Profile pull | one profile record | account signature | none |
| Deletion query | the owner's signed deletion notice of a forgotten space | owner's device signature; asked with a topic-key proof | forever (tombstone) |

## 2. Properties

- **P1 Agreement.** For every s, e and every d, d′ ∈ R(s, e): G_d(s, e) = G_d′(s, e).
- **P2 Authorization.** Every o ∈ L_d was permitted under ctx(s, e(o)).
- **P3 Delivery.** If o is live, d ∈ R(s, e(o)) and d did not author o, then eventually
  o ∈ L_d, under the fairness condition Φ (section 5).
- **P4 Convergence.** If L_d and L_d′ differ only in erased or expired ops, then
  F(L_d) = F(L_d′).
- **P5 Availability.** Let W_d be the set of files referenced by a live op in L_d, allowed
  by the download policy π, and not in B_d. Under Φ_blob, eventually W_d = ∅.
- **P6 Record convergence.** Two devices that hold the same set of records for account a
  show the same profile for a.
- **P7 Soft-state convergence.** Within one heartbeat, every device shows, for account a,
  the same function of the newest beat of each device in D(a).
- **P8 Person-level coherence.** The settings that describe the person converge across
  D(a) (which ones: R17).
- **P9 Honest marks.** A delivery mark is a monotone function of evidence the device has
  observed, and it eventually reflects that evidence whichever carrier produced it.

**The principle.** State every obligation as a predicate over the device's own state and
let one reconciler drive it to true, instead of attaching it to the arrival of data on one
carrier (level-triggered reconciliation, the anti-entropy idea of Demers et al. 1987). A
side effect hung off one carrier ("download this file when a live message arrives") is
missed in every configuration where the data comes by another.

## 3. Inventory of replicated state

| Datum | Who may write | Carriers | Merge rule | Status |
|---|---|---|---|---|
| Commits and space context | committer, checked by every member (`authorize_commit`, `authorize_context_change`) | gossip, peer buffer (durable), relay folder, Welcome | one chain; while the relay works its folder alone decides: min-hash within its window (D2); otherwise two-way race by BLAKE3 min-hash (`relay::winner`) | a split without a relay (3 or more racing commits, a lost or late lower hash, F8) heals by rolling back to a fork point (R18) when found within 4 epochs and 3 days and the side rolled back only refreshed keys; members that cannot reach a working relay still follow gossip, and R18 never overturns a commit the folder picked (F9 residual) |
| Chat ops: posts, polls, votes, pins | author account, gated by roles at e(o) | gossip, peer buffer, relay folder, bundle, link history, DM route, repair | grow-only set; fold by key(o) | numbered and linked per device (D4): a receiver sees a gap and asks for catch-up, the author resends an op a device's acknowledgement lacks, under the current epoch, and any member that holds an op in an inner gap serves it from its log, checked against the next op's link (R16); still lost when the missed op is the author's newest and the author has given up, or when no holder is reachable (F10 residual) |
| Edits, deletes, moderation | target's author, or a higher-ranked moderator | as chat ops | newest edit by key wins; delete permanent, in either order | sound (permutation-tested) |
| Reactions | reactor | as chat ops | newest op per (target, emoji, reactor) | sound |
| Space-state ops: channels, emoji, pins, policy | per permission | as chat ops, always in the bundle | per-kind folds | sound |
| Lamport time of an op | the author's clock for that space | with the op | per space; an op stamped above `logical_cap(e)` of its sending epoch e is dropped by every member (R7) | **fixed** (L1) |
| Call ops | author account | as chat ops, never in a bundle | newest op per author by `CallOrderKey` = (author's wall clock, logical, id), stamped after every call op of the account the sender holds; ONE device of an account is in a call of a space (R8) | **fixed** (L5, L19) |
| Role assignments | Manage roles, judged per epoch | commits (space context) | the context of the agreed epoch; an account's roles go in the commit that removes its last leaf (R9) | **fixed** (L3) |
| Private-channel membership | the private channel's members, under its own roles | commits of the private channel | follows the parent named in its agreed context (R10) | **fixed** (L9) |
| Profile record | any device of the account, signed | gossip, peer buffer, relay folder, profile pull | max of (version, H(record)) (R6); a device signs a new version only for an edit, and its settings follow the record (R19) | **fixed** (F6, L18) |
| Account record | account root | gossip, peer buffer, link | KERI log merge; a fork raises `AccountForked` | not examined in depth |
| File bytes, custom emoji images | sender serves, any holder re-serves | blob fetch, relay file buffer | content-addressed; the download reconciler (R1) | **fixed** (F1) |
| Avatar bytes | the account | blob fetch, relay file buffer | content-addressed; the picture reconciler (R19): every cached profile's picture, our own included, until held | **fixed** (L18) |
| Space icon | Manage space | blob fetch, relay file buffer | content-addressed; level-triggered with retries. The setting device makes the bytes ONCE (the square framed in the crop step, 8-bit PNG, at most 256 KiB, `runner/src/picture.rs`) and only the `FileRef` rides the commit; every member checks it with `validate_space_icon`, never the pixels. The setter keeps the blob from its GC (`protect_blob`, plus `OWN_ICON_GRACE` until a context names it) | sound |
| Member state: presence, status, screen share, protocol | each device | signal lane | per device, newest `sent_ms`; account view is a join (R4) | **fixed** (F4) |
| Typing, watching | each device | signal lane | per beat / per device | sound |
| Peer buffer acknowledgements | each device, explicitly (`Signal::Ack`: per originating device, the op numbers it holds, and its epoch) | signal lane | per device, newest `sent_ms`; a frame goes once every roster device that needs it holds it (R2) | **fixed** per device (F2) and explicit (F2b) |
| Relay acknowledgements | each device | relay folder ack files | per device | sound |
| Join requests, Welcome mailbox | joiner, admitter | direct, relay join folder | durable retry until delivered or 7 days | DEFERRED #8 |
| The person's spaces (joined or left) | the person, from any of their devices | note-to-self ops (`Content::Personal`): its DM routes, relay, bundle | per space, the newest entry wins by `PersonalOrderKey` = (author's wall clock, logical, id), stamped after every entry for the key the sender holds (R12, R17) | **fixed** (L11, L22) |
| Where to dial a device for a call (media reach) | each device in a call | signal lane | per device, newest `sent_ms`; forgotten after 35 s (R13) | **fixed** (L12) |
| A space's deletion, after every member forgot the space | the owner, signed | the deleting commit's context, then tombstones via deletion queries | final; applied only from the owner the asker knows (R14) | **fixed** (L10) |
| Read marks | the person, from any of their devices | note-to-self ops (`PersonalKey::ReadMark`, 30-day lifetime) | union per channel: the op numbers read per author device, plus a Lamport floor for ops with no number (R17) | **fixed** (F7, L2) |
| Verified marks, declined private channels, volumes, notification levels | the person | note-to-self ops (`PersonalKey::{Verified, PrivateLeft, Volume, Notify}`) | per key, the newest entry wins by `PersonalOrderKey` (as above); a verified mark holds only under the root it names (R17) | **fixed** (F7, L22) |
| Delivery marks | local | acknowledgements | Saved (not handed on yet), Handed on (a neighbour or the relay took it), Received (another device acknowledged it); Received overrides a "not sent" (D5) | **fixed** (F5) |

## 4. Which carrier triggers which follow-up

The same op can arrive by seven carriers. A follow-up that is driven from the log (the
"any carrier" column) cannot miss one.

| Follow-up | How it is triggered | Covers |
|---|---|---|
| Download a file or custom emoji image | `loop_state/file_wants.rs`: every step's `MessageReceived` (all carriers pass `drain`; the bundle path notes its files before it drops the per-message events), plus a full rescan at start, on `SpaceJoined` / `HistoryShared`, and every 10 minutes | any carrier |
| Download from the relay file buffer | `pump_depot_media`, scans live messages | any carrier |
| Fetch a space icon | `pump_space_icons`, from the agreed context | any carrier |
| Fetch avatar bytes (R19) | `loop_state/avatars.rs`: every 5 s (at once after a `ProfileUpdated` from any step), the picture of every cached profile, ours included, not held; one provider per try (the relay's file buffer, else each learned peer of the account's spaces in turn: a round asks every peer 3 s apart, and only between rounds does the pause grow, 20 s doubling to 10 min); tries, failures and "no peer known" are logged at info; held is re-checked each sweep and our own picture is re-served from disk first | any carrier of the record |
| Reply with our own beat | `reply_to_new_presence` on gossip; heartbeat | gossip, heartbeat |
| Join or leave a space the person joined or left on another device | `loop_state/linked_spaces.rs`: the fold of the note to self, at start, every 15 s, and at once when a personal entry lands | any carrier of the note to self |
| Rejoin the other half of an overlay after a network break | `loop_state/overlay_redial.rs`: while another device of a space has sent no acknowledgement for 2.5 minutes (`Engine::quiet_devices`; presence stays online 11 minutes), ask the overlay to join up to 3 remembered members that are not neighbours, then ask for catch-up; first try after 30 s, then doubling to 10 minutes, ±25 % jitter, reset once everyone is heard | gossip overlay, catch-up |
| Count a channel's badges again after another device read it (R17) | `loop_state/read_marks.rs`: each linked-spaces run unions the person's marks into the engine's and emits `ReadMarkChanged` for a mark that grew | any carrier of the note to self |
| Apply the person's settings (R17) | `loop_state/settings.rs`: each linked-spaces run reports each key's winner (`PersonalSettings`) when the list changed; the app re-applies a verified mark when it meets the account or sees its root rotate | any carrier of the note to self |
| Dial a call member | `loop_state/reach.rs`: on a roster change, on every reach beat, and every 10 s for a call member we have no media connection to | signal lane, learned peers, gossip neighbours |
| Ask for ops a device numbered and we lack (D4) | `Engine::note_op_received` (a gap in a device's numbers, on any carrier that decrypts the op) and `on_ack_beat` (the device's own acknowledgement shows a tail), at most every 10 s per space | any carrier |
| Ask a member for ops in an inner gap (R16) | `Engine::repair_tick`, from every tick: an inner gap in a device's numbers above its floor, whose next op we hold with a link, asked of one member whose acknowledgement holds it (rotating), at most every 30 s per space and 16 ops per ask | any carrier (the gap and the link are recorded on every carrier that decrypts an op) |
| Serve ops a member asked for (R16) | `Engine::on_repair_ask`: ops of the range we hold, from our log, newest first, one per signal, only ops sent once every current member was seated; at most once per 5 s per asker | signal lane |
| Resend our op a device lacks (D4) | `Engine::review_sent`, on every acknowledgement and every tick: a device whose acknowledgement, made 30 s or more after the send and at or past the op's epoch, lacks it; with post history switched off, not once a device seated after the op's epoch is in the roster (it would read the resend) | acknowledgements |
| Learn that a space was deleted while away | `loop_state/deletion_query.rs`: every space we hold, 3 s after we first see it, then every 6 hours, asks up to 8 remembered peers | deletion query (a former member's tombstone) |

**The download reconciler (rule R1).** The want set is a predicate over local state: every
file a live, valid op of an active space references, that the policy π allows and that we
do not hold. Each wanted file is tried one provider at a time with a growing pause (15 s
doubling to 15 minutes): the relay's file buffer if it holds the file, else each learned
peer of every space that references it and of every space its authors are in, in turn.
At most 4 downloads run at once. Nothing is persisted: the set is recomputed from the log.

**The download policy π (decision D6).** A pure function of the file and the network, never
of the carrier (`auto_downloads`): images (attachments and custom emoji) up to 16 MiB on any
network; any other file up to 25 MiB on an unmetered network; everything else on click.
iOS counts as metered until the runner can tell Wi-Fi from cellular.

## 5. Configuration space and fairness

A configuration is one value on each dimension below. Every obligation must hold in every
configuration that meets its fairness condition.

| # | Dimension | Values |
|---|---|---|
| 1 | Relation of sender to receiver | same device; sibling device of the same account; another account |
| 2 | Online overlap of a holder and the receiver | now; later, within the buffer's 3 days; later, after 3 days; never; only with a former member who forgot the space (R14) |
| 3 | Relay folder | none; working; failing; replaced by a new link; relay-only mode on some members |
| 4 | Receiver's membership at e(o) | member; joined later (newcomer); sibling linked later; sibling that joined or left the space on another device of the account (R12); removed; left; banned; removed, left or banned in the PARENT of a private channel |
| 4b | Builds in one space | one version; an older build that reads only part of the space context (it never rewrites it, R11) |
| 5 | Carrier that delivers first | gossip; catch-up; relay folder; bundle; link history; DM route; repair from a member's copy |
| 6 | Concurrent commits at one epoch | 0; 1; 2; 3 or more; during a partition |
| 7 | Op concurrent with a commit | no; yes, receiver applies the commit first; yes, op first |
| 8 | Restart or crash | none; mid-commit; mid-batch; mid-fetch; mid-upload |
| 9 | Platform lifecycle | desktop, always running; iPhone, suspended in the background |
| 10 | Network path | same LAN; internet, direct; internet, via n0 relays |
| 11 | Clock skew between devices | none; minutes; hours |

A new feature that adds a value to a dimension (a new carrier, a new membership state)
adds it here and checks every obligation against it.

**Fairness.** Delivery cannot be promised unconditionally without a server:

- **Φ for ops.** Some device that holds o is online at the same time as d within the
  retention of a carrier that can still serve o, or a working relay folder holds o. For an
  op in an inner gap (d holds a later op of the same device) any member that holds o in
  its LOG can serve it, at any later time (R16).
- **Φ_blob for files.** The devices that hold f (or the relay file buffer) and d are
  reachable together infinitely often while f is wanted.
- **Agreement** needs no fairness for safety in the two-way race. For three or more
  concurrent commits or a late lower hash it is reached EVENTUALLY (R18): members may
  disagree until every commit of the epoch reaches every member, which needs Φ for the
  commits within 4 epochs and 3 days of the split.

## 6. Findings and rules

| # | Finding | Breaks | Rule | Status |
|---|---|---|---|---|
| F1 | Files fetched only on live arrival, from one peer, once | P5 | R1 + D6 | **fixed**: one download reconciler |
| F2 | Peer buffer acknowledged per account, so a sibling's sends let frames be pruned before the other device got them | P3 | R2 | **fixed**: per device |
| F2b | Acknowledgements are implicit (a device's send acknowledges everything buffered), so a device that sends before its catch-up finished acknowledges ops it never got | P3 | R2, explicit | **fixed**: explicit acknowledgements in D4's numbers |
| F3 | No past-epoch keys: an op decrypted after the next commit is lost, its sender sees Sent | P3, P9 | D1, R2, R18 | **fixed** for the previous epoch, 10 minutes; older: the author resends it under the current epoch (D4). A post queued behind our own commit is numbered when queued, so a restart no longer loses it; commits are on in the simulator's must-hold run |
| F4 | Member state keyed per account: two devices overwrite each other | P7 | R4 | **fixed** |
| F5 | Delivery mark set once, never revised | P9 | D5 | **fixed**: an acknowledgement marks it Received |
| F6 | Profile versions tie across devices and stay divergent | P6 | R6 | **fixed** |
| F7 | Person-level settings stay on one device | P8 | D3, R17 | **fixed** |
| F8 | Three or more concurrent commits, or a late lower hash, fork | P1 | R18 | **fixed** when the side that loses only refreshed keys, found within 4 epochs and 3 days (fork points); a split found later, or one whose losing side changed members, roles or settings, stays split (R18) |
| F9 | Gossip and the relay folder pick commit winners differently | P1 | D2 | **fixed** while every member reaches the relay; a member that cannot still follows gossip |
| F10 | No repair of history older than the peer buffer | P3 | D4, R16 | **fixed** for inner gaps: any member serves from its log, checked by links; a lost NEWEST op of a device that is gone for good, and history from before a device joined, stay out of reach |
| F11 | OpenMLS keeps a sender's message key for only 4 newer messages from that sender (`out_of_order_tolerance` 5), so a frame lost on gossip and read later by catch-up or the relay folder, after 5 live ones, can never be decrypted. Found by the simulator (docs/simulator.md) | P3 | R2, R16 | kept at 5 on purpose: the author's resend under the current generation (R2) and repair from any member's copy (R16) deliver the op anyway. Measured for a window of 64 (PQ suite, two members): a message write grows from ~2.35 KB to ~2.65 KB with no loss, up to ~9.3 KB (vs ~2.8 KB) with every other frame lost and ~15.7 KB (vs ~3.2 KB) right after 64 lost in a row, per lossy sender, and the skipped keys would sit on disk until used (forward secrecy, RFC 9420 §9.2) |
| L1 | One op stamped at the fixed Lamport cap pinned every receiver's engine-wide clock; their later ops were dropped by everyone, in every space | P3 | R7 | **fixed** |
| L2 | A read mark over Lamport time misses ops that arrive late with a low time (offline posts) | P8 | D3, R17 (ops named by device and number) | **fixed** |
| L20 | Settings and read marks never synced until a space was made or left after linking (no note to self); one changed in the 10 s before quitting was never written and an older entry was applied over it at the next launch | P8 | R17 (`start_note_to_self`, `flush_personal_now`) | **fixed** |
| L3 | Roles survived a kick or a leave, so rejoining restored them | P2 | R9 | **fixed** |
| L4 | An older build dropped context fields it did not know when it edited the context | P1 | R11 | **fixed** |
| L5 | Call ops name an account: one device leaving took the person out of a call another device was in | P4 | R8 | **fixed** |
| L8 | Ownership could go to an account with no leaf: nobody could delete or hand on the space | P2 | `authorize_owner` | **fixed** |
| L9 | Bans, kicks and leaves of the parent did not reach its private channels | P2 | R10 | **fixed** (honest clients; see R10) |
| L10 | A member offline for longer than the others kept a deleted space never learned of the deletion: nobody who held the space was left to serve the commit | P2, P3 | R14 | **fixed** |
| L11 | Linking copied the account's spaces once: spaces and private channels created, joined or left later stayed on one device | P8 | R12 | **fixed** |
| L12 | A call member was dialed only at learned peers and current gossip neighbours, once: a device that was neither (a linked device, a member outside a 5-peer gossip view) never got voice to or from some members | P7 | R13 | **fixed** |
| L13 | With D1, a kicked or demoted member kept sending ops under the previous epoch's keys for 10 minutes, judged by its old roles (a kicked moderator could still erase posts) | P2 | D1 (`still_permitted`) | **fixed** |
| L14 | Members re-announced their profile and account record only when a new ACCOUNT joined a space, so a new device of a member account never learned the others' names (GUI test 2026-12-26) | P6 | announce marks keyed by device | **fixed** |
| L15 | Quitting during a call logged no leave, and the app folded call ops in arrival order and evicted people on presence, so devices disagreed on who was in a call and a restart showed nobody (GUI test 2026-12-26) | P4 | R8 (a quit leaves the call; the app shows the model's rooms less members known to be offline) | **fixed** |
| L16 | The app showed "Sending…" on every device of the author's account, so a post sent from one device stayed "Sending…" forever on the others (GUI test 2026-12-26) | P9 | marks only for ops this device sent (`EngineEvent::SentFromHere`) | **fixed** |
| L18 | A profile picture was fetched once, when its record first arrived (gossip or catch-up only), from the first learned peer of a shared space: if that one try failed, the record came through the relay folder, or the device restarted without the bytes, the picture never came. A linked phone showed initials for its own account (Alex, 2026-12-28). And every launch signed the device's own settings as a NEW profile version, so a linked device that started later replaced the account's about line and colour with its defaults | P5, P6 | R19 | **fixed** |
| L19 | Call ops were ordered by Lamport time alone. A device back from being away (a phone reopened) joined a call before catching up, so its join sorted BEFORE the leave its sibling device had logged minutes earlier: every other member showed the account out of the call until the device caught up and joined again (Alex, iPhone + Mac + Windows, 2026-12-29) | P4 | R8 (`CallOrderKey`: wall clock first) | **fixed** in new builds; an older build still orders by Lamport time and shows the old behaviour |
| L17 | After a network partition healed, two halves of a space that each kept a gossip neighbour never met again (gossip looks for peers only with none left): no message, beat or commit crossed until someone restarted (GUI test 2026-12-26) | P1, P3 | rejoin remembered members when a device's acknowledgements stop, with backoff and jitter (`IrohTransport::rejoin_space_peers`) | **fixed** |
| L21 | A blob a device had just stored (served or fetched) joined the blob store's keep-set only at the next periodic refresh (up to 10 s), so a store clean-up in between deleted it. A newly set profile picture vanished on the device that set it, the only copy, and no other device could ever fetch it (Alex's Windows device, 2026-12-29) | P5 | R19 (kept the moment it is stored) | **fixed** |
| L22 | A person's settings and spaces (note-to-self entries) were ordered by Lamport time alone. A device that was away (a phone reopened) changed a setting before catching up, so its change sorted BEFORE an older one its sibling had made: every device kept the older value (found reading code against the model while checking PR 106, 2026-12-30) | P8 | R17 (`PersonalOrderKey`: wall clock first, stamped after held entries) | **fixed** in new builds; an older build still orders by Lamport time |

### Rules in force

- **R1 Downloads.** Section 4.
- **R2 Explicit acknowledgements per device (D4, D5).** Every device numbers the chat ops
  it sends in a space, 1, 2, 3, ... (`KIND_OP` = `NumberedOp { seq, wire }`; a resend keeps
  its number; leaving keeps the counter, so a rejoin never reuses one). A receiver records
  the numbers it holds per originating device (`OpRanges`, `MembershipSlot::DeliveryIn`) on
  whatever carrier decrypted the op, and says so on the signal lane
  (`Signal::Ack(AckBeat { sent_ms, epoch, held })`, kind 8): soon after a change (2 s) and
  every minute; its own entry is every number it used, so a peer sees a tail it lacks.
  `harmony_relay::Relay` holds each buffered frame's tag (epoch, and `(device, seq)` for a
  numbered op) and prunes a frame once every roster device that needs it holds it, judged
  by the engine (`HoldJudge`): a numbered op by the acknowledgement, a commit or unnumbered
  frame once the device's acknowledged epoch is past it, and nothing a device was seated
  after (`DeliveryOut.joined`). A device's sends acknowledge nothing (F2b). The author
  tracks its ops (one stored row each) until every device that needs them holds them
  (3 days, 4096 at most):
  the first other device that holds one marks it Received (`EngineEvent::MessageDelivered`),
  and a device whose acknowledgement, made 30 s or more after the send and at or past the
  op's epoch, still lacks it gets it again under the current epoch (at most 5 times,
  backoff from a minute). Direct conversations send no acknowledgements: their frames are
  reaped by the TTL. TLA+ module `Delivery`, configuration `explicit`.
- **R4 Soft state per device.** Presence, manual status and screen share are kept per
  (space, account, device). The account is online, and sharing, if any device is. Its
  shown status comes from its online devices: Do not disturb over Active over Away, ties by
  the lowest device id (`account_status_view`). Events still flip per account.
- **D1 Past-epoch keys (built).** When a commit is merged, `crypto::SpaceGroup` keeps a copy
  of the group as it was (memory only, never persisted: kept in OpenMLS's own store it
  would add every leaf of that epoch, about 38 KB each, to every message's write). Only the
  storage entries and that epoch's space context are copied at the merge; the group is
  revived from them the first time a message of that epoch arrives (reviving it on every
  merge was about 40% of the cost of applying a commit). An
  application message of that epoch opens with the copy and is bound to its sender's leaf
  IN THAT EPOCH; the engine judges the op by THAT epoch's role table
  (`Engine::permitted_at`), so a member that decrypts it before a roles commit and one that
  decrypts it after give the same verdict. A ban silences the previous epoch too
  (`banned_since`), and so do a kick and a demotion (logic review L13,
  `Engine::still_permitted`): a receiver cannot tell a late honest op from one a modified
  client sent after the commit with the keys it kept, so an op of the previous epoch must
  ALSO come from an account that still holds a leaf and be allowed by the CURRENT roles
  (a `Leave` is exempt). Members that decrypt it before the commit keep it, so this adds
  to the residual below. The engine drops the copy `PAST_EPOCH_KEEP_MS` (10 minutes) after it
  first saw the new epoch, and a restart drops it. Residual: an op that arrives later than
  that is still lost and members can differ on it (D4 detects and repairs).
- **D2 The relay folder sequences commits (built).** While a space's relay works
  (`DepotLink::healthy`), the runner tells the engine (`Engine::set_commit_sequencer`).
  Then a commit is applied only from the folder (`apply_depot_frames`: min-hash among the
  commits stored within `DEPOT_COMMIT_WINDOW_MS` of the epoch's first, by the server's
  clock); gossip and catch-up commits are ignored; our own commit is not finalized by the
  settle timer but when the folder picks it (the runner hands our uploaded commits back
  with their stored time, since a reader never fetches its own files); and a foreign
  winner from the folder is adopted even against our own lower hash
  (`relay::adopt_sequenced`). A relay that fails hands commits back to the gossip rule,
  so nobody is stuck behind it. Residuals: a member that cannot reach a working relay
  follows gossip and can fork from the folder's readers (the `Commits` "mixed"
  configuration); a restart while our commit waits for the folder re-uploads it, and the
  copy's later stored time can differ from the time the others use. Commits take up to
  the window plus a poll (about 20 to 35 seconds) to apply.
- **R6 Profiles.** Records are ordered by (version, H(signing bytes)) and the maximum is
  kept, so concurrent edits from two devices converge on one record everywhere. The store
  accepts an equal version; the engine's order decides.

- **R7 Clocks.** One Lamport clock per space. An op stamped above
  `logical_cap(e) = (e + 1) · 2^32` for the epoch e it was SENT in is dropped on receipt
  (live, catch-up, relay, bundle) and never observed. A previous-epoch op (D1) is judged by
  the cap of ITS epoch, never the receiver's current one. The rule depends only on the op and
  the agreed epoch, so every member decides alike (a cap relative to what each receiver has
  seen would not). A forger can pin a space's clocks at the cap for one epoch: an honest send
  past it waits and stages a self-update, and the next epoch raises the cap
  (`Engine::dispatch_send`). TLA+ module `Clocks`.
- **R8 One device per call.** A call op names an account; the device whose join is not the
  account's newest call op hangs up WITHOUT logging a leave (`call_takeover`). "Newest" is
  by `harmony_model::CallOrderKey` = (the author's wall clock, logical, id), the same key in
  the model's fold and the runner (`note_call_op`): one person's devices act one after
  another in real time, while a device that was away holds a stale Lamport clock until it
  catches up (L19). The sender stamps a call op just after every call op of its own account
  it holds when that one is stamped later (`Engine::call_wall_clock`, a sibling up to 5 min
  ahead), so an op it has seen never sorts after its own; a wrong clock moves only its own
  account's call ops and the call lines they open or close (a join dated far ahead keeps
  that account "in" the call past its own later leave until presence shows it offline). A
  device whose clock runs SLOW and that had not seen its sibling's op still loses to it,
  as every device did before: the rule helps whenever clocks are closer than the time
  between the person's two actions. A late leave
  from a device that lost the call is answered by logging our join again. Quitting the app
  leaves its call first (a logged leave, bounded like the goodbye). The app shows a call's
  people as the model's rooms (order-independent) less members known to be offline, plus
  this device's own call (`helpers::live_call_rooms`).
- **R9 Roles leave with the member.** A commit that removes an account's last leaf drops its
  role assignments in the same commit (`without_roles_of_gone`); every member refuses one
  that keeps them (`ContextRefusal::RolesKept`). Dropping them needs no Manage roles.
- **R10 Private channels follow the parent.** A private channel's agreed context names its
  parent (`SpaceContext::parent`, fixed at creation; never the folded link). Level-triggered
  in the runner (`loop_state/private_follow.rs`): a device no longer in the parent hands
  any private channel it owns to the highest-ranked member still in the parent, then leaves
  it; a member missing from the parent is removed there (banned there too if the parent
  banned them) by ONE designee among the members who may remove them, at once for a parent
  ban and after a 10-minute grace otherwise (our view of the parent may lag). It is a normal
  kick or ban of the private channel, checked by every member under its own roles; what no
  member there may remove (a misbehaving owner) is reported, not forced.
- **R11 Older builds never rewrite the context.** New context information is appended as new
  fields at the END of `SpaceContext`. A build reads what it knows and refuses to edit a
  context it cannot re-encode byte for byte (`context_fully_read`,
  `EngineError::ContextNeedsUpdate`); its automatic removals wait for an updated member.

- **R12 The person's spaces follow them.** Each device records what the PERSON did in the
  account's note to self as a logged `Content::Personal(PersonalEntry)` keyed by
  `PersonalKey::Space`: joined (up to 3 contacts and the topic check) when it founds a space
  or a join of the person's own completes, left on every leave (its own, a removal, a ban, a
  forgotten deleted space, a private channel following its parent). The engine accepts such
  an entry only in a note to self whose context names the author alone (send, inbound,
  bundle); it travels in that conversation's newcomer bundle, so a device added later gets
  every entry. Per space the NEWEST entry wins, by `harmony_model::PersonalOrderKey` (the
  author's wall clock, then key(o); `fold_personal`, in the permutation test; see R17 for
  why and how the sender stamps it). `loop_state/linked_spaces.rs` closes the gap: an entry says joined and
  this device is neither in the space nor joining it, so it joins with no invite (a new
  device of a member account needs none), as a FOLLOWED join that records nothing on
  completion; an entry says left and this device is in the space, so it leaves quietly. A
  device never records "joined" for being in a space, so a stale device cannot undo a leave
  made elsewhere, and a space with a write of ours still waiting is left alone. A device alone
  in its account writes nothing (linking hands a new device the space list). Two notes to
  self made before either device saw the other are both joined (a sibling notice for a note
  to self is followed even when we hold one) and both read; writes go to the lowest id.
  Residual: concurrent writes in two such notes are ordered by their separate clocks.
- **R13 Calls dial where the member says it is.** Each device in a call beats its media
  address on the signal lane (`Signal::Reach`, every 10 s while in a call; a relay url only
  when it has a relay, direct addresses only without one, so no IP reaches members outside a
  relayless network). Every call member we hold no media connection to is redialed at its
  newest fresh address every 10 s, so one failed dial no longer leaves a pair silent.
- **R14 Deletion outlives the space.** The deleting commit's context carries the owner's
  signed notice (`SpaceContext::deletion_notice`, a `harmony_account::DeletionNotice`:
  space, owner account, time, the signing device's credential and its hybrid signature),
  and every member refuses a deletion without a valid one that names the committer and the
  same time. Applying the deletion keeps a TOMBSTONE (`MembershipSlot::Tombstone`: the
  notice and a query key derived from the topic key) that leaving never deletes. Each device
  asks the remembered peers of every space it holds whether it was deleted
  (`KxArtifact::DeletionQuery`, with `keyed_hash(query_key, own endpoint)`, so only members
  learn the answer and a proof cannot be replayed from another endpoint); a peer with a
  tombstone answers with the notice. The asker applies it only from a peer it asked, only
  if it names this space and a still-valid device of the space's owner AS THE ASKER KNOWS
  IT signed it, then deletes the space as the commit would have and forgets it at once,
  keeping the tombstone in turn. Residuals: a member who missed an ownership transfer
  cannot check the new owner's notice (it keeps the space until it leaves by hand), and an
  owner, or a former owner towards members who missed the transfer, can make a member
  drop the space locally while the others keep it (the owner could kick that member
  anyway; it is visible to the member as "deleted by" the owner).

- **R16 Repair from any member's copy (D4).** Every numbered op carries, under MLS, the chain
  value of its device's previous op (`KIND_LINKED_OP` = `LinkedOp { seq, prev, wire }`,
  protocol 31; `op_chain` = BLAKE3 derive-key `"harmony op chain v1"` over the op's id, number
  and own `prev`), and every holder records each op's link (id, `prev`, Lamport time,
  author) durably (`OpLinkStore`, table `op_links`, deleted with the space; a new table, so
  no schema bump). The Leave op is numbered and linked too, so a leaver's last op anchors
  the rest. A device that holds op n + 1 of a device but misses ops below it (an INNER gap
  above the device's floor; below its first held range it cannot tell missed ops from ops
  sent before it joined) asks one member whose acknowledgement holds them
  (`Signal::RepairAsk`, kind 9: at most 16 ops, every 30 s per space, holders and gaps
  rotating). That member serves what it holds of the range from its log, newest first, one
  op per signal (`Signal::RepairOp`, kind 10), stopping at the first it lacks. Anyone who
  misses a served op takes it only if the op above it, which it holds, links to it: the
  served op's id (recomputed from its bytes, so it binds author, space, time and content),
  number and own link hash to that op's `prev`, its author is that op's author, and its
  Lamport time is lower (so it fits under that op's epoch cap: a link is recorded only from
  an op that passed its send epoch's cap, and a taken op is checked against the current
  epoch's cap too). The member serving it
  therefore cannot invent or change an op, and a taken op's own link checks the next one
  down. A taken op passes the usual gates (expiry, erasure) and is judged by the CURRENT
  roles, since its send epoch is unknown; an account banned now is refused. A served op is
  sealed to the whole current epoch, so a member serves only ops whose send epoch (kept in
  the link; unknown, so never served on, for an op it took by repair) is at or after the
  epoch in which EVERY current roster device was seated (`DeliveryOut::joined`): a newcomer
  can never pull history from before it joined, whatever the space's history policy
  (security review of PR 84, 2026-12-26). Residuals: the
  roles of the send epoch are not re-checked (an op its author was not allowed to send can
  only be served by a member that kept it against the rule), and an author that equivocates
  in its own links can show different members different versions of its own op. The
  author's resend still goes first (asks start 30 s after a gap shows). The TLA+ `Delivery`
  module does not model it: its safety rests on the hash chain, checked by unit tests
  (`engine::repair`), and the end-to-end case is `tests/delivery.rs`.

- **R17 Read marks and settings follow the person (D3, protocol 32).** A channel's read
  mark is a `ReadMark { logical, devices }`: per author device, the ranges of op numbers
  read (R2's per-device numbers, the same on every device), and a Lamport floor for ops
  that carry no number (a newcomer bundle's, a direct conversation's) or come from a
  device the mark does not name. An op is read if its author device is named and its
  number is in the ranges, else if its Lamport time is at most the floor; so a post written
  offline, which lands late with a LOW Lamport time, is unread when it lands (logic review
  L2, `tests/logic_findings.rs`). Seeing a channel absorbs every op this device holds there
  and names every roster device (empty ranges for one we hold nothing of), with the floor
  at the space clock (`Engine::mark_read`). In a direct conversation, whose ops carry no
  number, the floor is instead the Lamport time of the newest line someone ELSE wrote that
  we hold: our own clock also counts what we wrote, so a message the other person wrote
  offline, before seeing ours, would have read as read when it landed (Alex 2026-12-29,
  `tests/direct.rs`). Each of their devices stamps in rising order, so a later op of a
  device we hold a line of is above the floor. Marks merge by UNION
  (`ReadMark::merge`), a CRDT, so no device's reading is lost whatever the order; a mark
  keeps at most 64 devices (the least-read go, falling back to the floor) and 8 ranges per
  device (the lowest gaps are filled: an op may read as read, never the reverse). The
  engine keeps the marks (`MembershipSlot::ReadMarks`), lists a channel's unread lines
  (`Engine::unread_lines`, which the app's badges count) and finds each op's number by id
  (table `op_numbers`, written with its link). The runner (`loop_state/read_marks.rs`)
  writes a changed mark into the note to self as `PersonalKey::ReadMark` at most every
  10 s per channel, with a 30-day lifetime (a device's later mark holds everything its
  earlier ones did), and every linked-spaces run merges the union of the person's marks
  and tells the app which channels to count again. The person's SETTINGS ride the same
  note to self, newest per key: `Verified(account)` (`Some(head)` = verified while the hash of
  the account log's latest event was `head`, read when the comparison STARTED and checked
  again when it matched: a device whose view of the account has another head does not show
  it, so a rotation ends the mark everywhere with no write; a fork may leave the head where
  it was, so the device that sees one always writes the mark off and forgets the entry it
  was told; a mark kept without its head is never shared; security review of this change,
  2026-12-26), `Volume(account)` (thousandths, ≤ 2000),
  `Notify(None | space)` and `PrivateLeft(space)`. "Newest" is by
  `harmony_model::PersonalOrderKey` = (the author's wall clock, logical, id), for these and
  for R12's spaces (Alex, 2026-12-30: the newest change wins; L22). Only the person's own
  devices write them, one after another in real time, while a device that was away holds a
  stale Lamport clock until it catches up, so Lamport order let a sibling's OLDER change
  win. The sender stamps an entry just after every entry for the same key it holds when
  that one is dated at or after its own clock (`Engine::personal_wall_clock`, a hybrid
  logical clock per key), with NO bound, so a change made after seeing another always wins
  over it, even over one a wrong clock dated far in the future. Read marks keep their own
  time (union merge; their lifetime counts from it). Residuals: between two changes neither
  device had seen, a device whose clock runs slow (or one dated far ahead by a wrong
  clock) still decides by its clock, so the rule picks the newest change whenever the clocks
  are closer than the time between the two changes; an entry is stamped when written (up
  to 10 s after the change); a build from before L22 still orders by Lamport time, so two
  devices on different builds can show different values until both update. The runner (`loop_state/settings.rs`)
  writes the app's changes (newest per key, every 10 s) and reports each key's winner to
  the app, minus keys it is still writing; once the account has another device and a note
  to self, the app writes every setting the report lacks. A device alone in its account
  writes nothing. Whatever has a mark or setting to write and finds no note to self
  starts one (`start_note_to_self`; before, only a space joined or left after linking did,
  so a freshly linked pair never synced either). The 10 s throttle never outlives the
  process: quitting, and leaving the screen (a phone may be stopped there), write what
  waits at once (`flush_personal_now`), so the next launch never reports an older entry
  over a change made just before (L20). A direct conversation's mark travels the same way (only the note to
  self's own is kept back: nothing in it is ever unread). The app never counts a badge by
  adding one per arrival: a message from someone else in a channel not in view has the
  engine count that channel again (`helpers::schedule_badge_recount`, one count per
  channel per 250 ms), so the live badge is the one a restart shows, and a copy of an op
  already held or read on another device adds nothing. An op already in the log that
  arrives again (a resend, a live copy of a bundle op, a direct conversation's request
  item sent again over the group after the accept, which has no number to tell) is not
  surfaced again (`inbound.rs`). Residuals: in a direct conversation, a message written
  offline by the other person's SECOND device, below the newest line of their first, reads
  as read; a setting changed while the device could not share it is overwritten by
  an older entry from another device. A device that joins the note to self later gets
  each key's NEWEST entry in its bundle (`bundle.rs`), so old read marks never crowd the
  person's spaces out of the budget; an older concurrent read mark left out only reads as
  unread. Theme,
  text size, audio devices, auto-watch and pane widths stay on the device.

- **R18 Heal a split by rolling back to a fork point (F8, DEFERRED #6; Alex 2026-12-26).**
  Every device keeps, durably, a FORK POINT for each of its last 4 epochs (table
  `fork_points`, `space ‖ epoch`; a new table, so no schema bump): the group's state as the
  epoch began, taken from the previous-epoch copy D1 keeps (only when the commit that left it
  was a key refresh: a point left by any other commit is never revived, so it keeps none,
  which spares a membership change writing the whole state again), the commit it left the epoch by
  and its author, whether that commit changed the group's leaves or the space context, our
  own intent if it was ours, and whether the relay folder sequenced the space then. Fork
  points older than the peer buffer's TTL (3 days) are dropped on the tick, and all of a
  space's when we leave it or it is deleted. A commit for an epoch we already left
  (`CommitConflict`, from gossip or catch-up) that is not the one we left it by WINS the
  epoch if its hash is smaller (the settle window's tie-break, so every device holding
  both picks the same). It is then checked at that epoch's fork point exactly like a live
  commit (`SpaceGroup::fork_from`: it must authenticate there, so a commit of another
  branch or a forgery is refused, and `authorize_commit` runs). **A rollback only ever
  undoes key refreshes** (security review of this change, 2026-12-26): it is refused
  unless every commit it would abandon, from the fork epoch on, changed neither the
  leaves nor the context, since any seated member holds an old epoch's keys and could
  grind a low-hash commit to undo a kick, ban, demotion, revocation, add or deletion made
  since. It is also refused when the winning commit's DEVICE no longer has a leaf here or
  is not valid (revoked), when its account is banned now, and when the folder picked the
  commit we took (members still following the folder would not switch). A failed revive
  is not retried for the same space for 2 s; old-epoch commits that arrive meanwhile are
  KEPT and processed again on the tick, and so are commits that applied at no fork point we
  hold or failed the settle window (the winning side's LATER commits can arrive before its
  commit for the split epoch): they are replayed after a switch, oldest epoch first (at
  most 16 of each per space, in memory). Catch-up hands a commit over once, so dropping one
  left the device split or an epoch behind for good (simulator, 2026-12-26). Otherwise the device SWITCHES: it continues
  from the fork point plus the winner, forgets the later fork points, hands back the
  intents of its abandoned commits (`CommitRejected`) and of a pending one, re-buffers the
  winner for catch-up, clears "behind", and re-dates the ops it sent after the fork with a
  fresh resend budget, so the winning side's acknowledgements make it resend them (R2).
  If the winner removes us, the device leaves as for any removal. The later commits of the
  winning side then arrive by catch-up and apply normally. "Behind" from a frame of the
  other side is cleared once every other roster device has acknowledged at our epoch since
  that frame (`clear_unconfirmed_behind`). Cost: up to 4 epochs' group secrets stay on
  disk for up to 3 days of the app running (forward secrecy for those epochs is that
  long, not one epoch; a device that is off keeps them until it next runs, though it will
  not use them). Residuals: a split whose abandoned side holds a change of members, roles
  or settings stays split, as does one found more than 4 epochs or 3 days later
  (warning); the folder rule wins over R18, so a member that missed the folder can stay
  split (F9 residual); a call in progress during a switch has no media keys until the
  space's epoch number passes the one it had reached on the side it left, or the app
  restarts (the SFrame key provider refuses to redefine an epoch number, its nonce guard;
  no nonce is reused). The TLA+ `Commits` module checks that switching converges
  (`MCCommits_heal`); `tests/fork.rs` and the simulator's directed and seeded runs check
  the engine.
- **R19 Profiles are the account's (L18, 2026-12-28).** A profile picture is wanted while a
  cached profile names it, OUR OWN included (it may have been set on another of our
  devices), whatever carried the record: the runner's picture reconciler
  (`loop_state/avatars.rs`) fetches each one we do not hold from one provider per try,
  the space relay's file buffer if it holds it, else each learned peer of every space the
  account is in, in turn: a round asks every peer 3 s apart (most members do not hold a
  given picture, and the owner's own device may be last in the list), and only between
  rounds does the pause grow (20 s, doubling, at most 10 min). A profile pull from an
  opened card likewise asks the next peer when one fails, and reports "couldn't refresh"
  only after every known peer failed. "Held" is checked again every sweep, never
  remembered, and our own picture is re-served from the bytes saved when it was set
  (`avatar_dir`) before any peer is asked. Every blob a device stores joins the blob
  store's keep-set the moment it is stored (`protect_blob`: served, fetched from a peer,
  or imported from a relay's file buffer, in the task that stored it): the store keeps only tagged or
  kept blobs, and the periodic keep-set refresh can be 10 s away, so a clean-up in
  between deleted a newly set picture on the device that set it (Alex's Windows
  device, 2026-12-29; L21, the `Blobs` module's `KeepAtOnce`). The bytes are made
  once, on the device that sets the picture (decoded, cropped, re-encoded), and only
  the reference travels: receivers judge only the reference's size and type. Any
  holder serves it (content-addressed, size-bounded, verified by hash). A picture set on
  a device is put in each of its spaces' relay file buffers, and the buffer counts the
  pictures of a space's members as referenced by it (`Engine::member_avatar_hashes`). A
  device signs a new profile version only for an actual change (the runner ignores a set
  that changes nothing), and the app takes the account's record into its local settings
  at launch and whenever a newer one arrives (`app/src/own_profile.rs`), so a launch never
  replaces what another device set. The level-triggered half is the rule the `Blobs`
  module checks.

## 7. The TLA+ model

[`spec/tla`](../spec/tla) has four modules. Each is checked at small bounds by TLC, in
several configurations: the configuration of the rule in force must hold, and the old or
unsafe rule must still fail, which shows the model can tell them apart.
`spec/tla/check.sh` runs them all and compares each outcome with the expected one.

| Module | Property | Configurations (expected outcome) | Bounds |
|---|---|---|---|
| `Delivery` | NoLoss (P3, safety form): an op sent is held everywhere or still buffered somewhere | acks per account (fails, F2); implicit per device (fails, F2b); explicit (holds, R2, built) | 2 accounts, 3 devices, 3 ops |
| `Blobs` | Available (P5, liveness under Φ_blob) | edge-triggered (fails, F1); level-triggered (holds, R1); level-triggered but a stored blob kept only from the next keep-set refresh, with clean-ups between (fails, L21) | 3 devices, 2 files |
| `Commits` | Agreement (P1) for one epoch; Converges (P1 eventually, under fairness) | gossip (fails, F8); mixed: some members cannot reach the relay and follow gossip (fails, the F9 residual); relay folder as sequencer for every member (holds, D2, built); gossip, eventually (fails: a split stays split); gossip with rollback to the fork point (holds, R18, built) | 3 members, 3 commits |
| `Clocks` | Agreement on accepting an op, and no honest op dropped, against a member who stamps any time | fixed cap (fails, L1); cap relative to the receiver's highest time seen (fails); cap per sending epoch with a commit past a pinned clock (holds, R7) | 2 honest devices, times up to 7, 2 commits |

What the model does not cover: MLS itself, the fold rules (tested by permutation in
`harmony-model`), age-based retention (the documented fairness limit), and anything below
the bounds. A finding in the model is a statement about the rule; the code is held to the
rule by its tests.

**When to change the model.** A change to an acknowledgement, a prune rule, a download or
fetch trigger, a commit winner rule or a new carrier for one of these updates the module
first, with a configuration for the old behaviour if the change fixes a bug.

## 8. References

- A. Demers et al., *Epidemic Algorithms for Replicated Database Maintenance*, PODC 1987.
- M. Shapiro, N. Preguiça, C. Baquero, M. Zawirski, *Conflict-free Replicated Data Types*,
  SSS 2011.
- V. Gomes, M. Kleppmann, D. Mulligan, A. Beresford, *Verifying Strong Eventual Consistency
  in Distributed Systems*, OOPSLA 2017, [arXiv:1707.01747](https://arxiv.org/abs/1707.01747).
- M. Kleppmann, H. Howard, *Byzantine Eventual Consistency and the Fundamental Limits of
  Peer-to-Peer Databases*, [arXiv:2012.00472](https://arxiv.org/abs/2012.00472).
- M. Weidner, M. Kleppmann, D. Hugenroth, A. Beresford, *Key Agreement for Decentralized
  Secure Group Messaging with Strong Security Guarantees*, CCS 2021,
  [eprint 2020/1281](https://eprint.iacr.org/2020/1281).
- K. Kohbrok, *Decentralized Messaging Layer Security*,
  [draft-kohbrok-mls-dmls](https://datatracker.ietf.org/doc/draft-kohbrok-mls-dmls/).
- L. Lamport, *Specifying Systems*, Addison-Wesley 2002, and the
  [TLA+ tools](https://github.com/tlaplus/tlaplus).
- The full study, with the derivation of each finding:
  [Harmony sync model: data flows, configurations and conflict rules](https://claude.ai/artifact/Rh1FiAUxygAMShJ5CEZk1r).
